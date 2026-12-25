//! `file:` URIs of local paths: [`path_to_file_uri`] encodes (the CLI's
//! file arguments) and [`file_uri_to_path`] decodes (the launcher's `%f`
//! and `%F`). A launch carries files as URIs (`LaunchExecute::uris`).
//!
//! The decoder reads a URI as `g_filename_from_uri` of `GLib` 2.91
//! (`glib/gconvert.c`) does: a query and a fragment are not part of the
//! path, the authority is empty or `localhost`, and an escaped `/` is
//! refused. Paths are UTF-8 here: one that is not, or that holds NUL, is
//! refused, never passed on altered.

use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

/// The `file://` URI of absolute `path`, every byte outside RFC 3986's
/// path characters percent-encoded; `None` for a relative path, which has
/// no `file:` URI. `.` and `..` components are resolved by name first, as
/// `g_canonicalize_filename` does (no symlink is read).
#[must_use]
pub fn path_to_file_uri(path: &Path) -> Option<String> {
    if !path.is_absolute() {
        return None;
    }
    let mut canonical = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                canonical.pop();
            }
            other => canonical.push(other),
        }
    }
    let mut uri = String::from("file://");
    for byte in canonical.as_os_str().as_encoded_bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/!$&'()*+,;=:@".contains(byte) {
            uri.push(char::from(*byte));
        } else {
            write!(uri, "%{byte:02X}").expect("writing to a String does not fail");
        }
    }
    Some(uri)
}

/// The scheme `text` starts with, when it starts with one and its `:`
/// (RFC 3986: a letter, then letters, digits, `+`, `-` or `.`;
/// `has_valid_scheme` of `GLib`'s `gio/gfile.c`). The one test of whether
/// text is a URI: [`file_uri_to_path`] and the CLI's file arguments read
/// it.
#[must_use]
pub fn uri_scheme(text: &str) -> Option<&str> {
    let (scheme, _) = text.split_once(':')?;
    let mut chars = scheme.chars();
    (chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
    .then_some(scheme)
}

/// Why a `file:` URI names no local path.
/// Wire variants: 0 `AnotherHost`, 1 `NoAbsolutePath`, 2 `MalformedEscape`,
/// 3 `ForbiddenCharacter`, 4 `NotUtf8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u8)]
pub enum FileUriError {
    /// The authority is neither empty nor `localhost`.
    AnotherHost = 0,
    /// No absolute path follows the scheme or the authority.
    NoAbsolutePath = 1,
    /// A `%` not followed by two hexadecimal digits.
    MalformedEscape = 2,
    /// An escaped `/`, or a NUL character, escaped or not.
    ForbiddenCharacter = 3,
    /// The decoded path is not UTF-8.
    NotUtf8 = 4,
}

impl std::fmt::Display for FileUriError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AnotherHost => "names another host",
            Self::NoAbsolutePath => "no absolute path",
            Self::MalformedEscape => "malformed escape",
            Self::ForbiddenCharacter => "a NUL character or an escaped '/'",
            Self::NotUtf8 => "path is not UTF-8",
        })
    }
}

impl std::error::Error for FileUriError {}

/// The local path `uri` names: `Ok(None)` when it is not a `file:` URI,
/// `Ok(Some(path))` for a `file:` URI of this host.
///
/// # Errors
///
/// The [`FileUriError`]: why a `file:` URI names no local path.
pub fn file_uri_to_path(uri: &str) -> Result<Option<String>, FileUriError> {
    let Some(rest) = uri_scheme(uri)
        .filter(|scheme| scheme.eq_ignore_ascii_case("file"))
        .map(|scheme| &uri[scheme.len() + 1..])
    else {
        return Ok(None);
    };
    let rest = rest.split_once(['?', '#']).map_or(rest, |(path, _)| path);
    let path = if let Some(authority) = rest.strip_prefix("//") {
        let (host, path) = authority
            .find('/')
            .map(|at| authority.split_at(at))
            .ok_or(FileUriError::NoAbsolutePath)?;
        if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
            return Err(FileUriError::AnotherHost);
        }
        path
    } else if rest.starts_with('/') {
        rest
    } else {
        return Err(FileUriError::NoAbsolutePath);
    };
    let mut bytes = Vec::with_capacity(path.len());
    let mut rest = path.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        let (decoded, after) = if byte == b'%' {
            let (hex, after) = tail
                .split_at_checked(2)
                .ok_or(FileUriError::MalformedEscape)?;
            let decoded = hex
                .iter()
                .all(u8::is_ascii_hexdigit)
                .then(|| std::str::from_utf8(hex).ok())
                .flatten()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .ok_or(FileUriError::MalformedEscape)?;
            if decoded == b'/' {
                return Err(FileUriError::ForbiddenCharacter);
            }
            (decoded, after)
        } else {
            (byte, tail)
        };
        if decoded == 0 {
            return Err(FileUriError::ForbiddenCharacter);
        }
        bytes.push(decoded);
        rest = after;
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| FileUriError::NotUtf8)
}
