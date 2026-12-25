//! The application launcher daemon.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_daemon_launcher::v1::spawn`); the
//! crate root exports nothing else.
//!
//! Linux only: desktop entries, the session bus and the user's systemd
//! manager are what it is built on. On any other target the generation
//! holds only `v1::main`, which fails saying so.

#![deny(clippy::unreachable)]

pub mod v1;
