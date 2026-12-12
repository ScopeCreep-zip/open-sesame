//! The identity of the current process.
//!
//! The effective IDs are the ones the kernel acts on: a file this process
//! creates is owned by its fs uid and gid, which follow the effective ones
//! (Linux `fs/inode.c` `inode_init_owner`), and a peer is told this
//! process's effective uid and gid (`SO_PEERCRED`, `net/core/sock.c`
//! `cred_to_ucred`). The real IDs differ from them only in a process that
//! changed identity (a set-user-ID executable), and a check of ownership or
//! of a peer against the real ID then refuses what the process made itself.

#![forbid(unsafe_code)]

use rustix::process::{getegid, geteuid};

/// The effective user ID of the current process: the owner of what it
/// creates, and the uid a peer is told it runs as.
#[must_use]
pub fn effective_uid() -> u32 {
    geteuid().as_raw()
}

/// The effective group ID of the current process: the group of what it
/// creates outside a set-group-ID directory.
#[must_use]
pub fn effective_gid() -> u32 {
    getegid().as_raw()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use super::*;

    /// Created under a parent with no set-group-ID bit, whose group would
    /// otherwise be inherited.
    #[test]
    fn a_directory_this_process_creates_is_owned_by_its_effective_ids() {
        let parent = tempfile::tempdir().unwrap();
        std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let created = parent.path().join("created");
        std::fs::create_dir(&created).unwrap();
        let metadata = std::fs::metadata(&created).unwrap();
        assert_eq!(metadata.uid(), effective_uid());
        assert_eq!(metadata.gid(), effective_gid());
    }
}
