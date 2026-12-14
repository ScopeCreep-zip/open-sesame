//! Cryptographic primitives for PDS.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_crypto::v1::EncryptionKey`); the crate
//! root exports nothing else.
#![forbid(unsafe_code)]

pub mod v1;
