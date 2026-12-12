//! Bounded, sanitized rendering of native diagnostic strings.
//!
//! libxpc and Security.framework descriptions are platform-provided text
//! of unbounded length. They are diagnostic only: never authority and
//! never parsed. Before they enter an error value they are truncated and
//! stripped of control characters so they cannot forge log lines or
//! terminal sequences. `raw` takes each native string and frees it; this
//! module holds only the rendering.

#![forbid(unsafe_code)]

/// Maximum characters retained from one native description.
pub const MAX_DIAGNOSTIC_CHARS: usize = 256;

/// Replace control characters with U+FFFD and truncate to
/// [`MAX_DIAGNOSTIC_CHARS`], marking truncation.
#[must_use]
pub fn sanitize(text: &str) -> String {
    let mut out: String = text
        .chars()
        .take(MAX_DIAGNOSTIC_CHARS)
        .map(|c| if c.is_control() { '\u{FFFD}' } else { c })
        .collect();
    if text.chars().nth(MAX_DIAGNOSTIC_CHARS).is_some() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_neutralized() {
        assert_eq!(sanitize("a\nb\x1b[31mc"), "a\u{FFFD}b\u{FFFD}[31mc");
    }

    #[test]
    fn long_text_is_bounded_and_marked() {
        let long = "x".repeat(MAX_DIAGNOSTIC_CHARS + 10);
        let out = sanitize(&long);
        assert_eq!(out.chars().count(), MAX_DIAGNOSTIC_CHARS + 1);
        assert!(out.ends_with('…'));
        assert_eq!(sanitize("short"), "short");
    }
}
