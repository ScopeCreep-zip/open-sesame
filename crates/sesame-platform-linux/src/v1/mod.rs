//! Linux API wrappers for PDS daemons and the storage helper.
//!
//! Provides safe Rust abstractions over Wayland toplevel protocols (window list, activation requests and events), Wayland
//! clipboard capture (data-control), D-Bus (the system bus, the
//! `NetworkManager` SSID monitor, application activation,
//! switcheroo-control's GPUs, polkit's authorization of a process), the
//! Secret Service credential store
//! (`keyring`), systemd notification and transient application units,
//! Landlock, seccomp-bpf, and the `AF_UNIX` `SOCK_SEQPACKET` socket of a
//! root service: its connecting end (`seqpacket`), the kernel-attested
//! identity of each peer and record at its listening end (`peer`), and a
//! peer's cgroup scope (`membership`).
//!
//! Contains NO business logic. Consumed by the daemon crates, the CLI and
//! the storage helper.
//!
//! # Feature flags
//!
//! - `desktop`: enables Wayland compositor integration and clipboard
//!   capture. Requires `wayland-client` on the libwayland backend
//!   (`wayland-backend`: `client_system`, `dlopen`),
//!   `wayland-protocols(-wlr)`, `wl-clipboard-rs`.
//! - `cosmic`: enables COSMIC-specific Wayland protocol support. Implies `desktop`.
//!   Pulls in GPL-3.0 dependencies (cosmic-client-toolkit, cosmic-protocols).
//!
//! Without any features, only headless-safe modules are available:
//! `sandbox`, `security`, `systemd`, `dbus`, `polkit`, `application`,
//! `switcheroo`, `keyring`, `cosmic_keys`, `seqpacket`, `peer`,
//! `membership`, `boot` (the running boot's identity), `process` (a
//! process's tie to the process that started it), `polkit_agent`
//! (polkit's text authentication agent, run for a command line),
//! `journal` (an entry sent to the system journal), `unit` (a service
//! unit's protections as its own process observes them).

// -- Always available (headless-safe) --
#[cfg(target_os = "linux")]
pub mod application;
#[cfg(target_os = "linux")]
pub mod boot;
#[cfg(target_os = "linux")]
pub mod cosmic_keys;
#[cfg(all(target_os = "linux", feature = "cosmic"))]
pub mod cosmic_theme;
#[cfg(target_os = "linux")]
pub mod dbus;
#[cfg(target_os = "linux")]
pub mod global_shortcuts;
#[cfg(target_os = "linux")]
pub mod journal;
#[cfg(target_os = "linux")]
pub mod keyring;
// pidfs inode equality is a process identity only where inode numbers are
// 64-bit, and the `PIDFD_GET_INFO` request encoding is the asm-generic one.
#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod membership;
#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub mod peer;
#[cfg(target_os = "linux")]
pub mod polkit;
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
#[cfg(target_os = "linux")]
pub mod switcheroo;
#[cfg(target_os = "linux")]
pub mod systemd;
#[cfg(all(test, target_os = "linux"))]
mod test_support;
#[cfg(target_os = "linux")]
pub mod unit;

// -- Desktop-only (requires `desktop` or `cosmic` feature) --
#[cfg(all(target_os = "linux", feature = "cosmic"))]
pub(crate) mod backend_cosmic;
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub(crate) mod backend_wlr;
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub mod clipboard;
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub mod compositor;
#[cfg(all(target_os = "linux", feature = "desktop"))]
pub mod wayland;
