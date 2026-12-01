//! daemon-launcher's parts: the desktop's applications (`catalog`), the
//! application each desktop role resolves to (`default_apps`), an entry's
//! command lines (`exec`), the terminal a terminal entry runs in
//! (`terminal`), a launched application's environment (`environment`) and
//! GPU (`gpu`), starting its process (`spawn`), the launch that composes
//! them (`launch`), the watch that keeps the catalog current (`watch`),
//! and the daemon that serves them over the IPC bus (`daemon`).
//!
//! Linux only: desktop entries, the session bus and the user's systemd
//! manager are what it is built on. On any other target the crate is
//! empty and its binary says so.
#![cfg(target_os = "linux")]

pub mod catalog;
pub mod daemon;
pub mod default_apps;
pub mod environment;
pub mod exec;
pub mod gpu;
pub mod launch;
pub mod spawn;
pub mod terminal;
pub mod watch;
