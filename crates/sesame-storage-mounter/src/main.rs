//! Boot-time workspace volume mounter (macOS `LaunchDaemon`).
//!
//! Fixed authority: read the root-owned enrollment the privileged helper
//! wrote, mount exactly the enrolled volume UUID at the canonical mount
//! point, verify the mounted identity pair, exit. It accepts no
//! arguments, reads no other configuration, never selects a volume by
//! label, never unmounts a foreign mount, and cannot create, delete,
//! encrypt, adopt, or reconfigure anything.
//!
//! Exit status is 0 only after fresh evidence shows the enrolled volume
//! and container at the mount point.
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

mod v1;

fn main() -> std::process::ExitCode {
    v1::run(sesame_types::v1::exact::driver::Governance::start())
}
