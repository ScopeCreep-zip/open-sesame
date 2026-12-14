//! Generation one of APFS mechanisms and storage orchestration adapters.
//!
//! The mechanisms are safe, single-shot, bounded wrappers around
//! `diskutil`, `apfs.util`, and `launchctl`, plus pure content transforms
//! for `synthetic.conf`, `fstab`, and `LaunchDaemon` plists. They produce
//! typed evidence and perform one native operation each. They contain no
//! Open Sesame policy, no retries, no sleeps, and no file I/O: the
//! privileged backend owns custody (`sesame_platform_unix::v1::custody`)
//! and convergence.
//!
//! - [`diskutil`]: bounded invocation, typed plist parsing, UUIDs parsed
//!   at the boundary.
//! - [`apfs`]: locate by UUID or by (non-unique) name; create, rename,
//!   delete, enable ownership.
//! - [`encryption`]: per-volume FileVault/locked classification.
//! - [`mount`]: what is mounted at a path; mount/unmount by UUID.
//! - [`synthetic`]: `synthetic.conf` content and `apfs.util -t`.
//! - [`fstab`]: managed UUID entry content.
//! - [`boot`]: `LaunchDaemon` plist rendering and `launchctl` lifecycle.
//!
//! The backend is `backend` (the contract's implementation), over
//! `evidence` (what one inspection reads), `plan` (evidence to ordered
//! actions), `condition` and `action` (the journaled vocabulary), and
//! `native` (the host as the backend sees it: one call per mechanism).

pub mod apfs;
pub mod boot;
pub mod diskutil;
pub mod encryption;
pub mod fstab;
pub mod mount;
pub mod synthetic;

// The backend reaches the host only through `native::Native`, so its
// evidence, plan, conditions and actions build wherever custody does,
// and its tests run it against a modelled host.
#[cfg(unix)]
pub mod action;
#[cfg(unix)]
pub mod backend;
#[cfg(unix)]
pub mod condition;
#[cfg(unix)]
pub mod evidence;
#[cfg(unix)]
pub mod native;
#[cfg(unix)]
pub mod plan;

#[cfg(test)]
mod diskutil_tests;
