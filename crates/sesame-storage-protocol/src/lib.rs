//! Host-local storage wire contracts, selected by implementation generation.
#![forbid(unsafe_code)]

#[cfg(unix)]
pub mod v1;
