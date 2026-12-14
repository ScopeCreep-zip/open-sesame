//! Page-aligned secure memory allocator for Open Sesame.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_memory::v1::ProtectedAlloc`); the crate
//! root exports nothing else.

#![deny(clippy::undocumented_unsafe_blocks)]
#![expect(
    unsafe_code,
    reason = "the workspace's one owner of mmap, mprotect, mlock, and memfd_secret"
)]

pub mod v1;
