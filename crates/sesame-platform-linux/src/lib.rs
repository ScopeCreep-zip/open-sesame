//! Linux API wrappers for PDS daemons and the storage helper.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_platform_linux::v1::sandbox`); the
//! crate root exports nothing else.
//!
//! `unsafe` is denied by the workspace lints. `v1::peer` and
//! `v1::membership::handle` state exceptions, each on one call into the
//! kernel that has no safe form.

pub mod v1;
