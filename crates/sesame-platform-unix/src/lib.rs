//! Shared POSIX primitives for Unix platforms.
//!
//! Safe descriptor-relative filesystem operations, process identity,
//! and ownership inspection that work identically on Linux and macOS
//! via `rustix`'s POSIX backend, and account resolution through the
//! name service.
//!
//! OS-specific extensions (Landlock, APFS, systemd, `LaunchDaemon`, etc.)
//! live in `sesame-platform-linux` and `sesame-platform-macos`.
//!
//! `v1::test_seams` (feature `test-seams`) is the one directory custody
//! accepts for tests, which every crate keeping its files through custody
//! tests with.
//!
//! `v1::custody`, `v1::publication`, `v1::process` and `v1::test_seams`
//! each forbid `unsafe`, which nothing inside them can lift. `v1::account` and
//! `v1::hidden_entry` and `v1::execution` are under the workspace's `deny`, with an exception
//! stated on each call into the C library that has no safe form: the
//! name-service interface, `sigaction(2)` and guarded execution.
#![cfg(unix)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::unwrap_in_result,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod v1;
