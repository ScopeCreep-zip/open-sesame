//! Shared POSIX primitives for Unix platforms.
//!
//! Descriptor-relative custody of files, atomic publication, account
//! lookup, process identity, and a password read from the controlling
//! terminal, the same on Linux and macOS through `rustix`'s POSIX backend.
//!
//! Nothing here classifies a repository, tells a mount point, or changes
//! an owner by path: those are `sesame-workspace`'s (`git::marker`,
//! `platform`) and the storage backends'.

pub mod account;
// Custody's no-clobber create needs `renameat_with(NOREPLACE)`, which
// exists on Linux-kernel and Apple targets.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
pub mod custody;
pub mod execution;
pub mod hidden_entry;
pub mod process;
pub mod publication;
#[cfg(all(
    any(test, feature = "test-seams"),
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )
))]
pub mod test_seams;
