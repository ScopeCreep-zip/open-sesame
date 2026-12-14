//! Configuration schema, validation, hot-reload, and policy override for PDS.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_config::v1::Config`); the crate root
//! exports nothing else.
#![forbid(unsafe_code)]

pub mod v1;
