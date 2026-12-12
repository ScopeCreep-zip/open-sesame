//! Encrypted secret storage.
//!
//! Architecture (ADR-SEC-002):
//! - Individual secrets stored in an encrypted local store (`SQLCipher` via rusqlite)
//! - Cross-profile isolation is cryptographic: a different vault key per
//!   profile, not namespace-based
//!
//! Key hierarchy, every derivation under the vault's `hkdf`
//! (`sesame_crypto::v1::derive_key`):
//!   master key (unwrapped by an enrolled factor) → per-profile vault key
//!   (`SQLCipher` page key) → per-entry AES-256-GCM key
//!
//! This crate contains NO platform-specific code.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_secrets::v1::SqlCipherStore`); the crate
//! root exports nothing else.
#![forbid(unsafe_code)]

pub mod v1;
