//! Pluggable authentication backends for vault unlock.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_auth::v1::AuthDispatcher`); the crate
//! root exports nothing else.
#![forbid(unsafe_code)]

pub mod v1;
