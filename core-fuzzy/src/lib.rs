//! Search for PDS: entries of ranked fields matched by tiers (exact, word
//! prefix, substring, fuzzy, with typos), folded for case and accents, and
//! ranked with per-profile usage persisted in `SQLite`.
//!
//! - [`Folded`]: text folded for matching, mapped back to its source
//! - [`Entry`], [`Field`]: what is searched
//! - [`Index`]: matches ranked by one order, their [`RankKey`]s — tier,
//!   pinned, choice, field, position, score scaled by frecency — then
//!   entry order, each entry's usage its [`Standing`] (none for
//!   [`Index::search`]); keys of other sources (another index, a search
//!   engine across a process boundary) compare alike, so their matches
//!   merge into one ranking ([`RankKey::order`])
//! - [`FrecencyDb`]: a profile's launches and the queries they were chosen
//!   for (feature `frecency`)
//! - [`SearchEngine`]: an index ranked by a profile's usage, and the
//!   standing of any entry for a query (feature `frecency`)
//!
//! Fuzzy matching is frizbee's (Smith-Waterman with affine gaps and typo
//! resistance); this crate decides the tiers, the folding and the ranking.
//! The `frecency` feature (default) adds the `SQLite` usage ranking; without
//! it the crate depends on neither `SQLite` nor `core-types`.
#![forbid(unsafe_code)]

mod fold;
#[cfg(feature = "frecency")]
mod frecency;
mod index;
#[cfg(feature = "frecency")]
mod search;

pub use fold::Folded;
#[cfg(feature = "frecency")]
pub use frecency::{Forget, FrecencyDb, Scores};
pub use index::{Entry, Field, Highlight, Hit, Index, RankKey, Standing, Tier};
#[cfg(feature = "frecency")]
pub use search::{AppUsage, Matches, SearchEngine, usage_in};
