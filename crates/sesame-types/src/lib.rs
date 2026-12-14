//! Shared types, error types, and message schema for the PDS bus.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_types::v1::Request`); the crate root
//! exports nothing else.
#![deny(unsafe_code)]

pub mod v1;
