//! Search for PDS: tiered matching of entries of ranked fields, ranked with
//! per-profile usage.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_fuzzy::v1::Index`); the crate root
//! exports nothing else.
#![forbid(unsafe_code)]

pub mod v1;
