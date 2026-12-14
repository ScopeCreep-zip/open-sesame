//! Matching a query against entries of ranked fields.
//!
//! A query is its whitespace-separated words, each folded
//! ([`crate::v1::fold`]). Every word must match the entry, in some field. A
//! word's match in a field is the first of these tiers that holds
//! ([`Tier`]):
//!
//! 1. [`Tier::Exact`]: a word of the field (or the whole field) is the
//!    query word;
//! 2. [`Tier::Prefix`]: a word of the field starts with it;
//! 3. [`Tier::Substring`]: the field contains it;
//! 4. [`Tier::Fuzzy`]: its characters appear in the field in order
//!    (frizbee's Smith-Waterman alignment, no typos);
//! 5. [`Tier::Typo`]: they do allowing typos: one for a word of 4 to 7
//!    characters, two from 8 ([`typo_budget`]); none for a shorter word.
//!
//! A word's best match is the one of the best tier, then of the field of
//! the lowest rank, then the earliest (the index of the field word it
//! starts in), then the highest frizbee score. As in
//! `g_desktop_app_info_search` of `GLib` 2.91, an entry ranks by its worst
//! word: its tier, rank and position are the worst of its words', its
//! score their sum.
//!
//! Every match is ranked by one order, its [`RankKey`] ([`RankKey::order`]),
//! whatever produced it: this index, another index of the same kind of
//! entries (a picker's windows), or a search engine across a process
//! boundary. The keys of different sources compare alike, so their matches
//! merge into one ranking:
//!
//! 1. their [`Tier`]: an exact match ranks above any prefix match, and so
//!    on;
//! 2. pinned before unpinned, when pinning ranks (its standing's
//!    `pinned`);
//! 3. how often the entry was chosen for the query (its standing's
//!    `chosen`);
//! 4. the rank of the field matched;
//! 5. the position matched;
//! 6. the match score scaled by frecency: `(score + 1) * (1 + f)`, `f` the
//!    entry's frecency over the highest (0.0 to 1.0), so frecency at most
//!    doubles a score and orders entries that match alike.
//!
//! Within one index, entries whose keys are equal keep the order they were
//! given in ([`Index::rank`]).

use crate::v1::fold::Folded;
use frizbee::{CaseMatching, Config, Matcher, Pattern, PatternConfig};
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::ops::Range;

/// One searchable text of an entry, and its rank among the entry's
/// fields: a match in a field of a lower rank ranks first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub rank: u8,
    pub text: String,
}

/// A searchable item: its id and its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub fields: Vec<Field>,
}

/// How a query word matched, best first (see the module documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    Exact,
    Prefix,
    Substring,
    Fuzzy,
    Typo,
}

impl Tier {
    /// Every tier, best first: its position here is its number
    /// ([`Tier::number`]).
    pub const ALL: [Self; 5] = [
        Self::Exact,
        Self::Prefix,
        Self::Substring,
        Self::Fuzzy,
        Self::Typo,
    ];

    /// The tier's number, 0 for the best: what a key carries across a
    /// process boundary.
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            Self::Exact => 0,
            Self::Prefix => 1,
            Self::Substring => 2,
            Self::Fuzzy => 3,
            Self::Typo => 4,
        }
    }

    /// The tier numbered `number`; `None` for a number no tier has.
    #[must_use]
    pub fn from_number(number: u8) -> Option<Self> {
        Self::ALL.get(usize::from(number)).copied()
    }
}

/// A match's place in the one order (see the module documentation).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RankKey {
    pub tier: Tier,
    /// Whether the entry is pinned and pinning ranks.
    pub pinned: bool,
    /// How often the entry was chosen for the query (decayed).
    pub chosen: f64,
    /// The rank of the field matched.
    pub field_rank: u8,
    /// The index of the field word the match starts in.
    pub position: usize,
    /// The match score scaled by frecency.
    pub score: f64,
}

impl RankKey {
    /// How `self` ranks against `other`: `Less` when `self` ranks first.
    #[must_use]
    pub fn order(&self, other: &Self) -> std::cmp::Ordering {
        self.tier
            .cmp(&other.tier)
            .then_with(|| other.pinned.cmp(&self.pinned))
            .then_with(|| other.chosen.total_cmp(&self.chosen))
            .then_with(|| self.field_rank.cmp(&other.field_rank))
            .then_with(|| self.position.cmp(&other.position))
            .then_with(|| other.score.total_cmp(&self.score))
    }
}

/// A matched span of an entry's field: `range` is a byte range of the
/// field's text as given, on character boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Highlight {
    /// The index of the field in the entry's `fields`.
    pub field: usize,
    pub range: Range<usize>,
}

/// A query: its folded words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Query {
    words: Vec<String>,
}

impl Query {
    pub(crate) fn parse(text: &str) -> Self {
        Self {
            words: text
                .split_whitespace()
                .map(|word| Folded::new(word).text().to_owned())
                .filter(|word| !word.is_empty())
                .collect(),
        }
    }

    /// The query in one canonical spelling: its folded words, one space
    /// apart. Queries typed differently that match alike share it.
    #[cfg(feature = "frecency")]
    pub(crate) fn key(&self) -> String {
        self.words.join(" ")
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.words.is_empty()
    }
}

/// How many typos a query word of `word`'s length may contain.
fn typo_budget(word: &str) -> u16 {
    match word.chars().count() {
        0..4 => 0,
        4..8 => 1,
        _ => 2,
    }
}

/// An entry the whole query matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    /// The entry's position in the index.
    pub entry: usize,
    pub tier: Tier,
    pub rank: u8,
    pub position: usize,
    pub score: u32,
    pub highlights: Vec<Highlight>,
}

struct IndexedField {
    rank: u8,
    folded: Folded,
    words: Vec<Range<usize>>,
}

impl IndexedField {
    /// The index of the word that byte `at` of the folded text is in, or
    /// follows.
    fn word_at(&self, at: usize) -> usize {
        self.words
            .partition_point(|word| word.start <= at)
            .saturating_sub(1)
    }
}

struct Indexed {
    id: String,
    fields: Vec<IndexedField>,
}

/// What an entry's usage adds to its rank ([`Index::rank`]): whether it
/// is pinned (and pinning ranks), how often it was chosen for the query
/// searched (decayed), and its frecency over the highest (0.0 to 1.0). The
/// default is no usage.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Standing {
    pub pinned: bool,
    pub chosen: f64,
    pub frecency: f64,
}

/// A ranked match.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub id: String,
    /// Its place in the one order; its score is frizbee's summed over the
    /// query words, scaled by frecency: `(score + 1) * (1 + f)`.
    pub key: RankKey,
    /// The matched spans of the entry's fields.
    pub highlights: Vec<Highlight>,
}

/// Entries folded for matching.
#[derive(Default)]
pub struct Index {
    entries: Vec<Indexed>,
}

impl Index {
    /// `entries`, folded for matching; the order given is the order ties
    /// keep ([`Index::search`]).
    #[must_use]
    pub fn new(entries: Vec<Entry>) -> Self {
        Self {
            entries: entries
                .into_iter()
                .map(|entry| Indexed {
                    id: entry.id,
                    fields: entry
                        .fields
                        .into_iter()
                        .map(|field| {
                            let folded = Folded::new(&field.text);
                            let words = folded.words();
                            IndexedField {
                                rank: field.rank,
                                folded,
                                words,
                            }
                        })
                        .collect(),
                })
                .collect(),
        }
    }

    /// How many entries are indexed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no entry is indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every entry `query` matches, best first, ranked by the matches alone
    /// ([`Index::rank`] without usage). An empty query matches every entry,
    /// in the order given, without highlights.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<Hit> {
        self.rank(query, |_| Standing::default())
    }

    /// Every entry `query` matches, best first, ranked by the module
    /// documentation's order, each entry's usage its `standing` (by id).
    #[must_use]
    pub fn rank(&self, query: &str, standing: impl Fn(&str) -> Standing) -> Vec<Hit> {
        self.ranked(&Query::parse(query), standing)
    }

    /// [`Index::rank`] of a parsed query.
    pub(crate) fn ranked(&self, query: &Query, standing: impl Fn(&str) -> Standing) -> Vec<Hit> {
        let mut ranked: Vec<(usize, Hit)> = self
            .matches(query)
            .into_iter()
            .map(|candidate| {
                let usage = standing(self.id(candidate.entry));
                let key = RankKey {
                    tier: candidate.tier,
                    pinned: usage.pinned,
                    chosen: usage.chosen,
                    field_rank: candidate.rank,
                    position: candidate.position,
                    score: (f64::from(candidate.score) + 1.0) * (1.0 + usage.frecency),
                };
                let hit = Hit {
                    id: self.id(candidate.entry).to_owned(),
                    key,
                    highlights: candidate.highlights,
                };
                (candidate.entry, hit)
            })
            .collect();
        ranked.sort_by(|(a_at, a), (b_at, b)| a.key.order(&b.key).then_with(|| a_at.cmp(b_at)));
        ranked.into_iter().map(|(_, hit)| hit).collect()
    }

    /// The id of the entry at `entry`.
    pub(crate) fn id(&self, entry: usize) -> &str {
        &self.entries[entry].id
    }

    /// The entries `query` matches, in index order. An empty query matches
    /// every entry alike, without highlights.
    pub(crate) fn matches(&self, query: &Query) -> Vec<Candidate> {
        if query.is_empty() {
            return (0..self.entries.len())
                .map(|entry| Candidate {
                    entry,
                    tier: Tier::Exact,
                    rank: 0,
                    position: 0,
                    score: 0,
                    highlights: Vec::new(),
                })
                .collect();
        }
        let mut words: Vec<WordMatcher> = query.words.iter().map(|w| WordMatcher::new(w)).collect();
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(at, entry)| {
                let hits: Vec<WordHit> = words
                    .iter_mut()
                    .map(|word| word.best(entry))
                    .collect::<Option<_>>()?;
                Some(candidate(at, entry, hits))
            })
            .collect()
    }
}

/// The entry at `at`, matched by every word of a query as `hits`.
fn candidate(at: usize, entry: &Indexed, hits: Vec<WordHit>) -> Candidate {
    let mut tier = Tier::Exact;
    let (mut rank, mut position, mut score) = (0, 0, 0_u32);
    let mut bytes: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for hit in hits {
        tier = tier.max(hit.tier);
        rank = rank.max(hit.rank);
        position = position.max(hit.position);
        score = score.saturating_add(u32::from(hit.score));
        bytes.entry(hit.field).or_default().extend(hit.bytes);
    }
    let highlights = bytes
        .into_iter()
        .flat_map(|(field, bytes)| {
            entry.fields[field]
                .folded
                .source_ranges(bytes)
                .into_iter()
                .map(move |range| Highlight { field, range })
        })
        .collect();
    Candidate {
        entry: at,
        tier,
        rank,
        position,
        score,
        highlights,
    }
}

/// One query word's match in one field.
struct WordHit {
    tier: Tier,
    rank: u8,
    position: usize,
    score: u16,
    field: usize,
    /// The matched bytes of the field's folded text.
    bytes: Vec<usize>,
}

impl WordHit {
    /// Its order among a word's matches: lowest first.
    fn key(&self) -> (Tier, u8, usize, Reverse<u16>) {
        (self.tier, self.rank, self.position, Reverse(self.score))
    }
}

/// A query word and the matchers of its fuzzy tiers.
struct WordMatcher {
    word: String,
    strict: Matcher,
    typo: Option<Matcher>,
}

impl WordMatcher {
    fn new(word: &str) -> Self {
        // Both sides are folded: case no longer tells anything.
        let config = Config::default().casing(CaseMatching::Ignore);
        let pattern = || Pattern::new(word, PatternConfig::default());
        let budget = typo_budget(word);
        Self {
            word: word.to_owned(),
            strict: Matcher::new(pattern(), &config.clone().max_typos(Some(0))),
            typo: (budget > 0).then(|| Matcher::new(pattern(), &config.max_typos(Some(budget)))),
        }
    }

    /// This word's best match among `entry`'s fields.
    fn best(&mut self, entry: &Indexed) -> Option<WordHit> {
        let mut best: Option<WordHit> = None;
        for (index, field) in entry.fields.iter().enumerate() {
            if let Some(hit) = self.in_field(index, field)
                && best.as_ref().is_none_or(|known| hit.key() < known.key())
            {
                best = Some(hit);
            }
        }
        best
    }

    /// This word's match in `field`, the field at `index`.
    fn in_field(&mut self, index: usize, field: &IndexedField) -> Option<WordHit> {
        let hit = |tier, position, score, bytes| WordHit {
            tier,
            rank: field.rank,
            position,
            score,
            field: index,
            bytes,
        };
        if let Some((tier, position, range)) = literal(&self.word, field) {
            return Some(hit(tier, position, 0, range.collect()));
        }
        let text = field.folded.text();
        let (tier, matched) = match self.strict.match_one_indices(text, 0) {
            Some(matched) => (Tier::Fuzzy, matched),
            None => (Tier::Typo, self.typo.as_mut()?.match_one_indices(text, 0)?),
        };
        let bytes: Vec<usize> = matched
            .indices
            .iter()
            .filter_map(|&byte| usize::try_from(byte).ok())
            .collect();
        let position = bytes.first().map_or(0, |&first| field.word_at(first));
        Some(hit(tier, position, matched.score, bytes))
    }
}

/// `word`'s literal match in `field`: its tier, position and folded byte
/// range, the best of the literal tiers.
fn literal(word: &str, field: &IndexedField) -> Option<(Tier, usize, Range<usize>)> {
    let text = field.folded.text();
    if text == word {
        return Some((Tier::Exact, 0, 0..text.len()));
    }
    let mut prefix = None;
    for (position, range) in field.words.iter().enumerate() {
        let candidate = &text[range.clone()];
        if candidate == word {
            return Some((Tier::Exact, position, range.clone()));
        }
        if prefix.is_none() && candidate.starts_with(word) {
            prefix = Some((
                Tier::Prefix,
                position,
                range.start..range.start + word.len(),
            ));
        }
    }
    prefix.or_else(|| {
        text.find(word)
            .map(|at| (Tier::Substring, field.word_at(at), at..at + word.len()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, fields: &[(u8, &str)]) -> Entry {
        Entry {
            id: id.to_owned(),
            fields: fields
                .iter()
                .map(|&(rank, text)| Field {
                    rank,
                    text: text.to_owned(),
                })
                .collect(),
        }
    }

    /// The candidate of each matched entry, by id.
    fn matched(entries: Vec<Entry>, query: &str) -> Vec<(String, Candidate)> {
        let index = Index::new(entries);
        index
            .matches(&Query::parse(query))
            .into_iter()
            .map(|candidate| (index.id(candidate.entry).to_owned(), candidate))
            .collect()
    }

    fn tier_of(entries: Vec<Entry>, query: &str) -> Option<Tier> {
        matched(entries, query).first().map(|(_, c)| c.tier)
    }

    #[test]
    fn each_word_takes_the_first_tier_that_holds() {
        let firefox = || vec![entry("firefox", &[(0, "Firefox Web Browser")])];
        assert_eq!(tier_of(firefox(), "firefox"), Some(Tier::Exact));
        assert_eq!(tier_of(firefox(), "web"), Some(Tier::Exact));
        assert_eq!(tier_of(firefox(), "fire"), Some(Tier::Prefix));
        assert_eq!(tier_of(firefox(), "fox"), Some(Tier::Substring));
        assert_eq!(tier_of(firefox(), "ffx"), Some(Tier::Fuzzy));
        assert_eq!(
            tier_of(firefox(), "browsr"),
            Some(Tier::Fuzzy),
            "a deletion"
        );
        assert_eq!(tier_of(firefox(), "browzer"), Some(Tier::Typo));
        assert_eq!(tier_of(firefox(), "fxx"), None, "too short for a typo");
    }

    #[test]
    fn case_and_accents_do_not_matter() {
        let cafe = || vec![entry("cafe", &[(0, "Café Straße")])];
        assert_eq!(tier_of(cafe(), "CAFE"), Some(Tier::Exact));
        assert_eq!(tier_of(cafe(), "café"), Some(Tier::Exact));
        assert_eq!(tier_of(cafe(), "strasse"), Some(Tier::Exact));
    }

    /// Every word must match; the entry is as good as its worst word.
    #[test]
    fn an_entry_ranks_by_its_worst_word() {
        let entries = || {
            vec![
                entry("writer", &[(0, "LibreOffice Writer")]),
                entry("draw", &[(0, "LibreOffice Draw")]),
            ]
        };
        let found = matched(entries(), "lib w");
        let tier = |id: &str| found.iter().find(|(e, _)| e == id).map(|(_, c)| c.tier);
        assert_eq!(
            tier("writer"),
            Some(Tier::Prefix),
            "both words are prefixes"
        );
        assert_eq!(tier("draw"), Some(Tier::Substring), "w is inside draw");
        assert!(matched(entries(), "lib calc").is_empty());
    }

    /// A word's match is taken from the field of the lowest rank among its
    /// matches of the best tier, and from the earliest word in it.
    #[test]
    fn a_word_prefers_the_lower_ranked_field_and_the_earlier_word() {
        let found = matched(
            vec![entry("t", &[(0, "Console"), (2, "terminal shell")])],
            "term",
        );
        assert_eq!((found[0].1.tier, found[0].1.rank), (Tier::Prefix, 2));
        let found = matched(
            vec![
                entry("calc", &[(0, "Calculator")]),
                entry("lo", &[(0, "LibreOffice Calc")]),
            ],
            "calc",
        );
        let position = |id: &str| found.iter().find(|(e, _)| e == id).unwrap().1.position;
        assert_eq!(position("calc"), 0);
        assert_eq!(position("lo"), 1);
    }

    /// Highlights are byte ranges of the field as given, whole characters,
    /// for the literal and the fuzzy tiers alike.
    #[test]
    fn highlights_are_ranges_of_the_source_text() {
        let found = matched(vec![entry("cafe", &[(0, "Le Café")])], "caf");
        assert_eq!(
            found[0].1.highlights,
            [Highlight {
                field: 0,
                range: 3..6
            }]
        );
        let found = matched(vec![entry("cafe", &[(0, "Le Café")])], "cfé");
        assert_eq!(found[0].1.tier, Tier::Fuzzy);
        let ranges: Vec<Range<usize>> = found[0]
            .1
            .highlights
            .iter()
            .map(|h| h.range.clone())
            .collect();
        assert_eq!(ranges, [3..4, 5..8], "c, then f and é (two bytes)");
    }

    #[test]
    fn an_empty_query_matches_everything_alike() {
        let found = matched(vec![entry("a", &[(0, "A")]), entry("b", &[(0, "B")])], "  ");
        assert_eq!(found.len(), 2);
        assert!(
            found
                .iter()
                .all(|(_, c)| c.tier == Tier::Exact && c.highlights.is_empty())
        );
    }

    #[test]
    fn typo_budgets_grow_with_the_word() {
        assert_eq!(typo_budget("abc"), 0);
        assert_eq!(typo_budget("abcd"), 1);
        assert_eq!(typo_budget("abcdefg"), 1);
        assert_eq!(typo_budget("abcdefgh"), 2);
    }

    /// A search ranks by the matches alone; entries that match alike keep
    /// the order they were given in, and an empty query lists every entry in
    /// it.
    #[test]
    fn searches_rank_by_match_and_keep_the_given_order_on_ties() {
        let index = Index::new(vec![
            entry("2", &[(1, "Firefox"), (0, "GitHub")]),
            entry("0", &[(0, "Files")]),
            entry("1", &[(0, "Firefox")]),
            entry("3", &[(0, "Files")]),
        ]);
        let ids = |query: &str| -> Vec<String> {
            index.search(query).into_iter().map(|hit| hit.id).collect()
        };
        assert_eq!(ids("firefox"), ["1", "2"], "rank 0 before rank 1");
        assert_eq!(ids("files"), ["0", "3"], "a tie keeps the given order");
        assert_eq!(ids(""), ["2", "0", "1", "3"]);
        assert_eq!(index.len(), 4);
        let hit = &index.search("fire")[0];
        assert_eq!(
            (hit.key.tier, &hit.highlights[..]),
            (
                Tier::Prefix,
                &[Highlight {
                    field: 0,
                    range: 0..4
                }][..]
            )
        );
    }

    /// Usage orders within a tier, never across tiers: a choice for the
    /// query before the field and position, frecency among matches alike.
    #[test]
    fn usage_ranks_within_a_tier() {
        let index = Index::new(vec![
            entry("term", &[(0, "Terminal")]),
            entry("files", &[(0, "Files"), (1, "terminal")]),
            entry("tex", &[(0, "Text Editor Terminus")]),
        ]);
        let ids = |query: &str, standing: &dyn Fn(&str) -> Standing| -> Vec<String> {
            index
                .rank(query, standing)
                .into_iter()
                .map(|hit| hit.id)
                .collect()
        };
        assert_eq!(
            ids("terminal", &|_| Standing::default())[..2],
            ["term", "files"],
            "both exact: the name's field first"
        );
        let chosen = |id: &str| Standing {
            chosen: f64::from(u8::from(id == "files")),
            ..Standing::default()
        };
        assert_eq!(
            ids("terminal", &chosen)[..2],
            ["files", "term"],
            "a choice outranks the field"
        );
        let used = |id: &str| Standing {
            frecency: f64::from(u8::from(id == "tex")),
            ..Standing::default()
        };
        assert_eq!(
            ids("term", &used),
            ["term", "tex", "files"],
            "frecency does not lift a match at a later word over the first"
        );
        assert_eq!(
            ids("", &used),
            ["tex", "term", "files"],
            "an empty query: frecency, then the given order"
        );
        let pinned = |id: &str| Standing {
            pinned: id == "files",
            ..Standing::default()
        };
        assert_eq!(
            ids("term", &pinned),
            ["files", "term", "tex"],
            "pinned ranks above field and position within the tier"
        );
    }

    /// Keys from different sources compare alike: the order is the key's,
    /// and a key crosses a process boundary by its tier's number.
    #[test]
    fn rank_keys_order_alike_and_tiers_round_trip_by_number() {
        let key = |tier, chosen, score| RankKey {
            tier,
            pinned: false,
            chosen,
            field_rank: 0,
            position: 0,
            score,
        };
        let exact = key(Tier::Exact, 0.0, 1.0);
        let chosen_prefix = key(Tier::Prefix, 5.0, 1.0);
        let prefix = key(Tier::Prefix, 0.0, 9.0);
        assert!(
            exact.order(&chosen_prefix).is_lt(),
            "a tier beats any usage"
        );
        assert!(chosen_prefix.order(&prefix).is_lt(), "a choice beats score");
        assert!(prefix.order(&prefix).is_eq());
        for tier in Tier::ALL {
            assert_eq!(Tier::from_number(tier.number()), Some(tier));
        }
        assert_eq!(Tier::from_number(5), None);
    }

    #[cfg(feature = "frecency")]
    #[test]
    fn query_keys_spell_queries_canonically() {
        assert_eq!(Query::parse("  Fire  FOX ").key(), "fire fox");
        assert_eq!(Query::parse("Café").key(), Query::parse("cafe").key());
    }
}
