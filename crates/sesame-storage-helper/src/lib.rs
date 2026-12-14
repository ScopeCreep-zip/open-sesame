//! The privileged host-local storage helper.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_storage_helper::v1::session`); the
//! crate root exports nothing else.
//!
//! The helper runs as root: no code path outside tests may panic, so the
//! panicking constructs are denied here, beyond the workspace's lints.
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
