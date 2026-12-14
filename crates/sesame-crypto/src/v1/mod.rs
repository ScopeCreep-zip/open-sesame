//! Cryptographic primitives for PDS.
//!
//! Provides AES-256-GCM encryption (with [`EncryptionKey::seal`], the one
//! random-nonce path), password-based key derivation
//! ([`derive_password_key`]), key derivation from key material
//! ([`derive_key`], [`derive_encryption_key`]), the OS random source
//! ([`random_bytes`]), `SecureBytes`
//! and `SecureVec` — all backed by page-aligned guard-page-protected memory
//! via `sesame_memory::v1::ProtectedAlloc`.
//!
//! This crate contains no `unsafe` code. All memory protection (the
//! mapping, its guard pages, its canary, its zeroizing) is delegated to
//! `sesame-memory`. A value protected memory has no room for is an error
//! (`sesame_types::v1::Error::SecureMemory`), never a panic.

mod derive;
mod encryption;
mod kdf;
mod random;
mod secure_bytes;
mod secure_vec;

pub use derive::{KeyContext, derive_encryption_key, derive_key};
pub use encryption::{EncryptionKey, NONCE_LEN, TAG_LEN};
pub use kdf::derive_password_key;
pub use random::random_bytes;
pub use secure_bytes::SecureBytes;
pub use secure_vec::{BufferFull, SecureVec};
