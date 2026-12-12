//! macOS API wrappers for PDS daemons and the storage helper.
//!
//! Provides safe Rust abstractions over:
//! - Authorization Services: the client's acquisition of a right
//!   (`authorization`), its ABI values (`authorization_abi`), and the
//!   policy database's right definitions (`authorization_db`)
//! - libxpc: the helper's Mach-service transport, with the code identity
//!   of every message checked (`xpc`)
//! - Accessibility (`AXUIElement`) — window management
//! - `CGEventTap` — input monitoring (listen-only, Accessibility TCC)
//! - `CGEventPost` — input re-emission (Accessibility TCC)
//! - `NSPasteboard` — clipboard with sensitivity annotations
//! - security-framework (Keychain) — per-profile named keychains
//! - `LaunchAgent` — plist generation, launchctl lifecycle
//! - TCC introspection — permission state query before prompting
//!
//! Contains NO business logic. The desktop modules are declarations only.

// The ABI values and the FFI-free acquisition core compile on every
// target, so their tests run where the gates run.
pub mod authorization;
pub mod authorization_abi;
#[cfg(target_os = "macos")]
pub mod authorization_db;
#[cfg(target_os = "macos")]
pub mod xpc;

#[cfg(target_os = "macos")]
pub mod accessibility;
#[cfg(target_os = "macos")]
pub mod clipboard;
#[cfg(target_os = "macos")]
pub mod input;
#[cfg(target_os = "macos")]
pub mod keychain;
#[cfg(target_os = "macos")]
pub mod launch_agent;
#[cfg(target_os = "macos")]
pub mod tcc;
