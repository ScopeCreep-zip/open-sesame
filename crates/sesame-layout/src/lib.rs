//! The PDS installation layout: the single owner of every location PDS
//! reads or writes, and of the files PDS publishes at them.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_layout::v1::Layout`); the crate root
//! exports nothing else.
#![forbid(unsafe_code)]

pub mod v1;
