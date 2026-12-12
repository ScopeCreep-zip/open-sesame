//! Windows API wrappers for PDS daemons.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_platform_windows::v1::…`); the crate
//! root exports nothing else.
#![forbid(unsafe_code)]

pub mod v1;
