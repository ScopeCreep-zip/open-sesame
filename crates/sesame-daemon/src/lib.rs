//! Daemon lifecycle shared by every PDS daemon: startup, logging, signals,
//! the configuration watch, the session with the bus, and the sandbox
//! capabilities.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_daemon::v1::EventLoop`); the crate root
//! exports nothing else.
#![forbid(unsafe_code)]

pub mod v1;
