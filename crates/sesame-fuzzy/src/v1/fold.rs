//! Text folded for matching, as `g_str_tokenize_and_fold` and
//! `g_str_to_ascii` of `GLib` 2.91 (`glib/gstrfuncs.c`) fold it: every
//! character is decomposed by compatibility (NFKD), its combining marks are
//! dropped and the rest is lowercased, so `Frédéric` folds to `frederic` and
//! a query `fred` finds it. The letters compatibility decomposition leaves
//! whole are written as the Latin letters they are read as
//! ([`EXPANSIONS`]): `Straße` folds to `strasse`.
//!
//! Folding is one-directional only by the query's content: the query is
//! folded the same way, so `fréd` finds `Frederic` too.
//!
//! A [`Folded`] text remembers which source character each of its bytes
//! came from, so a match found in the folded text highlights the source
//! text ([`Folded::source_ranges`]).

use std::ops::Range;
use unicode_normalization::char::{decompose_compatible, is_combining_mark};

/// Letters that compatibility decomposition leaves whole, and the folded
/// text each is written as.
const EXPANSIONS: [(char, &str); 15] = [
    ('ß', "ss"),
    ('ẞ', "ss"),
    ('æ', "ae"),
    ('Æ', "ae"),
    ('œ', "oe"),
    ('Œ', "oe"),
    ('ø', "o"),
    ('Ø', "o"),
    ('ł', "l"),
    ('Ł', "l"),
    ('đ', "d"),
    ('Đ', "d"),
    ('þ', "th"),
    ('Þ', "th"),
    ('ı', "i"),
];

/// A text folded for matching, and where each of its bytes came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folded {
    source: String,
    text: String,
    /// For every byte of `text`, the byte offset in `source` of the
    /// character it was folded from.
    origin: Vec<usize>,
}

impl Folded {
    /// `source`, folded (see the module documentation).
    #[must_use]
    pub fn new(source: &str) -> Self {
        let mut text = String::with_capacity(source.len());
        let mut origin = Vec::with_capacity(source.len());
        for (at, c) in source.char_indices() {
            let mut push = |c: char| {
                for lower in c.to_lowercase() {
                    text.push(lower);
                    origin.resize(text.len(), at);
                }
            };
            match EXPANSIONS.iter().find(|(from, _)| *from == c) {
                Some((_, letters)) => letters.chars().for_each(&mut push),
                None => decompose_compatible(c, |part| {
                    if !is_combining_mark(part) {
                        push(part);
                    }
                }),
            }
        }
        Self {
            source: source.to_owned(),
            text,
            origin,
        }
    }

    /// The folded text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The text it was folded from.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The byte ranges of the folded text's words: runs of alphanumeric
    /// characters (the token rule of `g_str_tokenize_and_fold`).
    #[must_use]
    pub fn words(&self) -> Vec<Range<usize>> {
        let mut words = Vec::new();
        let mut start = None;
        for (at, c) in self.text.char_indices() {
            match (start, c.is_alphanumeric()) {
                (None, true) => start = Some(at),
                (Some(from), false) => {
                    words.push(from..at);
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(from) = start {
            words.push(from..self.text.len());
        }
        words
    }

    /// The source byte ranges that `bytes` (offsets into the folded text)
    /// were folded from, ascending and merged: every source character one
    /// of them came from, whole. Offsets past the folded text are ignored.
    #[must_use]
    pub fn source_ranges(&self, bytes: impl IntoIterator<Item = usize>) -> Vec<Range<usize>> {
        let mut starts: Vec<usize> = bytes
            .into_iter()
            .filter_map(|byte| self.origin.get(byte).copied())
            .collect();
        starts.sort_unstable();
        starts.dedup();
        let mut ranges: Vec<Range<usize>> = Vec::new();
        for start in starts {
            let end = start
                + self.source[start..]
                    .chars()
                    .next()
                    .map_or(0, char::len_utf8);
            match ranges.last_mut() {
                Some(last) if last.end >= start => last.end = end,
                _ => ranges.push(start..end),
            }
        }
        ranges
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folded(text: &str) -> String {
        Folded::new(text).text().to_owned()
    }

    #[test]
    fn accents_drop_and_case_folds() {
        assert_eq!(folded("Frédéric"), "frederic");
        assert_eq!(folded("Ångström"), "angstrom");
        assert_eq!(folded("İstanbul"), "istanbul");
        assert_eq!(folded("ＦＵＬＬ"), "full", "compatibility forms");
        assert_eq!(folded("ﬁle"), "file", "ligatures decompose");
    }

    #[test]
    fn letters_without_a_decomposition_are_written_out() {
        assert_eq!(folded("Straße"), "strasse");
        assert_eq!(folded("Œuvre Æsir"), "oeuvre aesir");
        assert_eq!(folded("Øresund Łódź Đặng Þór"), "oresund lodz dang thor");
    }

    #[test]
    fn scripts_without_case_or_marks_stay() {
        assert_eq!(folded("日本語 テスト"), "日本語 テスト");
    }

    #[test]
    fn words_are_runs_of_alphanumerics() {
        let text = Folded::new("Visual Studio-Code 2");
        let words: Vec<&str> = text.words().into_iter().map(|w| &text.text()[w]).collect();
        assert_eq!(words, ["visual", "studio", "code", "2"]);
        assert!(Folded::new(" -- ").words().is_empty());
    }

    /// A match in the folded text highlights the source characters it came
    /// from, whole, however many bytes either side takes.
    #[test]
    fn folded_offsets_map_to_source_characters() {
        let text = Folded::new("Straße café");
        assert_eq!(text.text(), "strasse cafe");
        let at = text.text().find("sse").unwrap();
        let ranges = text.source_ranges(at..at + 3);
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0], 4..7, "ss and e: the ß (two bytes) and the e");
        let cafe = text.text().find("cafe").unwrap();
        let ranges = text.source_ranges(cafe..cafe + 4);
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0], 8..13);
        assert_eq!(&text.source()[ranges[0].clone()], "café");
        assert!(text.source_ranges([99]).is_empty());
    }
}
