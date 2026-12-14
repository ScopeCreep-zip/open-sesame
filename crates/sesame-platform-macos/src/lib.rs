//! macOS API wrappers for PDS daemons and the storage helper.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_platform_macos::v1::xpc`); the crate
//! root exports nothing else.
//!
//! `unsafe` is denied by the workspace lints. `v1::xpc::raw` and
//! `v1::xpc::ffi` (libxpc, libdispatch, Security.framework), the
//! `production` module of `v1::authorization` and the `native` module of
//! `v1::authorization_db` (Authorization Services) state exceptions; every
//! other module of `v1::xpc` forbids it.

pub mod v1;
