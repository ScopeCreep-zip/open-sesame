//! `/etc/synthetic.conf` content and materialization.
//!
//! The kernel processes `synthetic.conf` during early boot to create
//! synthetic entities at the root level: a single word on a line
//! creates an empty directory of that name. Between boots,
//! `apfs.util -t` re-reads the file and creates missing entries without
//! a restart; when that fails the change waits for a reboot.
//!
//! This module has no file I/O. Callers read and replace the file under
//! descriptor-relative custody rooted at
//! `sesame_product_identity::v1::MACOS_SYSTEM_CONFIGURATION_DIR`,
//! because `/etc` is a symbolic link.

use std::path::Path;
#[cfg(unix)]
use std::process::{Command, Stdio};

#[cfg(unix)]
use sesame_types::v1::PrivateCause;

/// Filename inside the system configuration directory.
pub const SYNTHETIC_CONF: &str = "synthetic.conf";

/// `apfs.util` materializes synthetic entities from the file.
pub const APFS_UTIL: &str = "/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util";

/// Evidence about one synthetic entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyntheticEntryState {
    /// The expected directory entry exists exactly.
    Present,
    /// No entry names this mount.
    Missing,
    /// An entry names this mount but is a symlink-style entry
    /// (`name<TAB>target`) or otherwise not the plain directory form.
    Conflicting { line: String },
}

/// Inspect `contents` for a plain directory entry `name`.
#[must_use]
pub fn inspect(contents: &str, name: &str) -> SyntheticEntryState {
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed == name {
            return SyntheticEntryState::Present;
        }
        if trimmed.split('\t').next() == Some(name) {
            return SyntheticEntryState::Conflicting {
                line: line.to_owned(),
            };
        }
    }
    SyntheticEntryState::Missing
}

/// `contents` with the plain directory entry `name` appended, or
/// unchanged if already present. Conflicting entries are left in
/// place; the caller must refuse before calling.
#[must_use]
pub fn with_entry(contents: &str, name: &str) -> String {
    if inspect(contents, name) == SyntheticEntryState::Present {
        return contents.to_owned();
    }
    let mut out = contents.to_owned();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(name);
    out.push('\n');
    out
}

/// `contents` without any plain directory entry `name`.
#[must_use]
pub fn without_entry(contents: &str, name: &str) -> String {
    let mut out = String::with_capacity(contents.len());
    for line in contents.lines().filter(|line| line.trim() != name) {
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// An OS error and a child exit status occupy different numeric domains.
#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
pub enum MaterializationError {
    #[error("synthetic directory command failed")]
    Io(#[source] PrivateCause),
    #[error("synthetic directory command did not succeed")]
    Exit(Option<i32>),
}

#[cfg(unix)]
impl From<std::io::Error> for MaterializationError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(PrivateCause::new(error))
    }
}

#[cfg(unix)]
impl MaterializationError {
    #[must_use]
    pub const fn exit_code(&self) -> Option<i32> {
        match self {
            Self::Io(_) => None,
            Self::Exit(code) => *code,
        }
    }
}

/// Ask APFS to create synthetic entities from the current file without
/// a reboot.
///
/// # Errors
///
/// Execution failure or non-zero exit; the caller then defers to a
/// reboot.
#[cfg(unix)]
pub fn materialize() -> Result<(), MaterializationError> {
    let status = Command::new(APFS_UTIL)
        .arg("-t")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(MaterializationError::Exit(status.code()))
    }
}

/// Whether the synthetic directory `name` exists at the root without
/// following a link.
#[must_use]
pub fn mount_point_exists(name: &str) -> bool {
    std::fs::symlink_metadata(Path::new("/").join(name)).is_ok_and(|metadata| metadata.is_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_other_entries_are_missing() {
        assert_eq!(inspect("", "workspace"), SyntheticEntryState::Missing);
        assert_eq!(inspect("nix\n", "workspace"), SyntheticEntryState::Missing);
    }

    #[test]
    fn plain_entry_is_present_and_comments_are_ignored() {
        assert_eq!(
            inspect("workspace\n", "workspace"),
            SyntheticEntryState::Present
        );
        assert_eq!(
            inspect("# workspace\nworkspace\n", "workspace"),
            SyntheticEntryState::Present
        );
        assert_eq!(
            inspect("# workspace\n", "workspace"),
            SyntheticEntryState::Missing
        );
    }

    #[test]
    fn symlink_entry_conflicts() {
        assert!(matches!(
            inspect("workspace\t/some/target\n", "workspace"),
            SyntheticEntryState::Conflicting { .. }
        ));
    }

    #[test]
    fn with_entry_is_idempotent_and_newline_safe() {
        assert_eq!(with_entry("", "workspace"), "workspace\n");
        assert_eq!(with_entry("nix", "workspace"), "nix\nworkspace\n");
        assert_eq!(
            with_entry("nix\nworkspace\n", "workspace"),
            "nix\nworkspace\n"
        );
    }

    #[test]
    fn without_entry_preserves_others() {
        assert_eq!(without_entry("nix\nworkspace\n", "workspace"), "nix\n");
        assert_eq!(without_entry("", "workspace"), "");
        assert_eq!(without_entry("workspace\n", "workspace"), "");
    }
}
