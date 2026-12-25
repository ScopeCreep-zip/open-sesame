//! Runtime-independent Linux primitives shared with the session entry stage.

#[cfg(target_os = "linux")]
pub mod boot;
#[cfg(target_os = "linux")]
pub mod cosmic_keys;
#[cfg(target_os = "linux")]
pub mod journal;
// pidfs inode equality is a process identity only where inode numbers are
// 64-bit, and the `PIDFD_GET_INFO` request encoding is the asm-generic one.
#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod membership;
#[cfg(target_os = "linux")]
pub mod notify;
#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod peer;
#[cfg(target_os = "linux")]
pub mod polkit_agent;
#[cfg(target_os = "linux")]
pub mod process;
#[cfg(target_os = "linux")]
pub mod sandbox;
#[cfg(target_os = "linux")]
pub mod security;
#[cfg(target_os = "linux")]
pub mod seqpacket;
#[cfg(all(test, target_os = "linux"))]
mod test_support;
#[cfg(target_os = "linux")]
pub mod unit;
