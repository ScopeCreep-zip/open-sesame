//! Shared types, error types, and message schema for the PDS bus.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_types::v1::Request`). The root also
//! exports the shared [`v1_uuid_identifier!`] and [`configuration_names!`] macros.
#![deny(unsafe_code)]

pub mod v1;
