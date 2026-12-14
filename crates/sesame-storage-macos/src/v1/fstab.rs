//! `/etc/fstab` UUID-based entry content.
//!
//! Entries name the volume by UUID, never by label: a label is not
//! unique and is the user's to change. A managed block is delimited
//! by marker comments so unrelated entries are preserved verbatim.
//!
//! This module has no file I/O. Callers read and replace the file under
//! descriptor-relative custody rooted at
//! `sesame_product_identity::v1::MACOS_SYSTEM_CONFIGURATION_DIR`.

/// Filename inside the system configuration directory.
pub const FSTAB: &str = "fstab";

/// Marker comment identifying the entry managed by Open Sesame.
pub const MANAGED_COMMENT: &str = "# Open Sesame workspace volume";

/// Evidence about the entry for a mount point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FstabEntryState {
    /// The entry for the mount point is the managed entry for the
    /// expected UUID, field for field.
    Correct { line: String },
    /// A `UUID=` entry names the expected UUID for the mount point with
    /// a filesystem type or options that are not the managed entry's.
    OtherOptions { line: String },
    /// An entry exists for the mount point but names a different UUID.
    WrongUuid { actual: String, line: String },
    /// An entry exists for the mount point that is not `UUID=`-based.
    Conflicting { line: String },
    /// No entry names the mount point.
    Missing,
}

/// Inspect `contents` for an entry whose second field is `mount_point`.
#[must_use]
pub fn inspect(contents: &str, mount_point: &str, expected_uuid: &str) -> FstabEntryState {
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split_whitespace();
        let (Some(source), Some(target)) = (fields.next(), fields.next()) else {
            continue;
        };
        if target != mount_point {
            continue;
        }
        let Some(uuid) = source.strip_prefix("UUID=") else {
            return FstabEntryState::Conflicting {
                line: line.to_owned(),
            };
        };
        if uuid.eq_ignore_ascii_case(expected_uuid) {
            // The UUID and the mount point are matched above; what is
            // left of the line is the type and the options, and nothing
            // after them.
            return if fields.eq([FILESYSTEM, OPTIONS]) {
                FstabEntryState::Correct {
                    line: line.to_owned(),
                }
            } else {
                FstabEntryState::OtherOptions {
                    line: line.to_owned(),
                }
            };
        }
        return FstabEntryState::WrongUuid {
            actual: uuid.to_owned(),
            line: line.to_owned(),
        };
    }
    FstabEntryState::Missing
}

/// The options of the managed entry. `noauto` keeps the system from
/// mounting before the synthetic mount point exists; the boot mounter
/// mounts at the right time. `owners` has the volume honor POSIX owner
/// and mode, which the workspace root's ownership rests on. `nosuid`
/// has set-ID bits on the volume ignored: the workspace is the user's
/// to write and grants no privilege. `noatime` has a read write no
/// access time. `nobrowse` is absent: the kernel defines it as marking
/// a filesystem that is not an appropriate path to user data
/// (`MNT_DONTBROWSE`), and a workspace is the user's data.
/// `diskutil mount` takes its options from this entry, so the entry is
/// written before the volume is first mounted.
pub const OPTIONS: &str = "rw,noatime,noauto,nosuid,owners";

/// The filesystem type of the managed entry.
pub const FILESYSTEM: &str = "apfs";

/// The managed entry line for `uuid` at `mount_point`.
#[must_use]
pub fn entry_line(uuid: &str, mount_point: &str) -> String {
    format!(
        "UUID={} {mount_point} {FILESYSTEM} {OPTIONS}",
        uuid.to_ascii_uppercase()
    )
}

/// `contents` with exactly one managed entry for `mount_point` naming
/// `uuid`; any previous entry for `mount_point` and any previous
/// managed comment are removed, everything else is preserved.
#[must_use]
pub fn with_entry(contents: &str, uuid: &str, mount_point: &str) -> String {
    let mut lines: Vec<String> = contents
        .lines()
        .filter(|line| !is_managed_or_target(line, mount_point))
        .map(str::to_owned)
        .collect();
    lines.push(MANAGED_COMMENT.to_owned());
    lines.push(entry_line(uuid, mount_point));
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// `contents` without the managed comment and without any entry for
/// `mount_point`.
#[must_use]
pub fn without_entry(contents: &str, mount_point: &str) -> String {
    let lines: Vec<&str> = contents
        .lines()
        .filter(|line| !is_managed_or_target(line, mount_point))
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn is_managed_or_target(line: &str, mount_point: &str) -> bool {
    if line.trim_start().starts_with(MANAGED_COMMENT) {
        return true;
    }
    let mut fields = line.split_whitespace();
    matches!((fields.next(), fields.next()), (Some(_), Some(target)) if target == mount_point)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "AAAA-BBBB";

    #[test]
    fn correct_entry_detected_case_insensitively() {
        let state = inspect(
            "UUID=aaaa-bbbb  /workspace\tapfs rw,noatime,noauto,nosuid,owners\n",
            "/workspace",
            UUID,
        );
        assert!(matches!(state, FstabEntryState::Correct { .. }));
    }

    #[test]
    fn the_expected_volume_under_other_options_is_not_the_managed_entry() {
        for line in [
            "UUID=AAAA-BBBB /workspace apfs rw,noauto\n",
            "UUID=AAAA-BBBB /workspace apfs rw,noauto,owners\n",
            "UUID=AAAA-BBBB /workspace hfs rw,noatime,noauto,nosuid,owners\n",
            "UUID=AAAA-BBBB /workspace apfs rw,noatime,noauto,nosuid,owners 0 0\n",
        ] {
            assert!(
                matches!(
                    inspect(line, "/workspace", UUID),
                    FstabEntryState::OtherOptions { .. }
                ),
                "{line}"
            );
        }
    }

    #[test]
    fn wrong_uuid_detected() {
        assert!(matches!(
            inspect("UUID=XXXX-YYYY /workspace apfs rw,noauto\n", "/workspace", UUID),
            FstabEntryState::WrongUuid { ref actual, .. } if actual == "XXXX-YYYY"
        ));
    }

    #[test]
    fn label_entry_conflicts() {
        assert!(matches!(
            inspect("LABEL=Workspace /workspace apfs rw\n", "/workspace", UUID),
            FstabEntryState::Conflicting { .. }
        ));
    }

    #[test]
    fn missing_and_comments() {
        assert_eq!(
            inspect("UUID=AAAA-BBBB /nix apfs rw,noauto\n", "/workspace", UUID),
            FstabEntryState::Missing
        );
        assert_eq!(inspect("", "/workspace", UUID), FstabEntryState::Missing);
        assert_eq!(
            inspect("# UUID=AAAA-BBBB /workspace apfs rw\n", "/workspace", UUID),
            FstabEntryState::Missing
        );
    }

    #[test]
    fn with_entry_replaces_managed_block_and_keeps_foreign_lines() {
        let before = "UUID=1111 /nix apfs rw\n# Open Sesame workspace volume\nUUID=OLD /workspace apfs rw,noauto\n";
        let after = with_entry(before, "new-1", "/workspace");
        assert_eq!(
            after,
            "UUID=1111 /nix apfs rw\n# Open Sesame workspace volume\nUUID=NEW-1 /workspace apfs rw,noatime,noauto,nosuid,owners\n"
        );
        assert!(matches!(
            inspect(&after, "/workspace", "NEW-1"),
            FstabEntryState::Correct { .. }
        ));
        assert_eq!(
            with_entry(&after, "new-1", "/workspace"),
            after,
            "idempotent"
        );
    }

    #[test]
    fn without_entry_preserves_foreign_lines() {
        let before = "UUID=1111 /nix apfs rw\n# Open Sesame workspace volume\nUUID=OLD /workspace apfs rw,noauto\n";
        assert_eq!(
            without_entry(before, "/workspace"),
            "UUID=1111 /nix apfs rw\n"
        );
        assert_eq!(
            without_entry(
                "# Open Sesame workspace volume\nUUID=OLD /workspace apfs rw\n",
                "/workspace"
            ),
            ""
        );
    }
}
