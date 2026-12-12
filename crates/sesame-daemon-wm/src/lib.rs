//! The window manager daemon: the Wayland overlay window switcher and
//! launcher.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_daemon_wm::v1::mru`); the crate root
//! exports nothing else.
//!
//! Linux only: the Wayland compositor, its layer shell and the overlay's
//! renderer are what it is built on. On any other target the generation
//! holds only `v1::main`, which fails saying so.

pub mod v1;
