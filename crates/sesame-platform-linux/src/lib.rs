//! Linux API wrappers for PDS daemons and the storage helper.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_platform_linux::v1::sandbox`); the
//! crate root exports nothing else.
//!
//! The workspace denies `unsafe` by default. `sesame-arch-tests` limits
//! local exceptions to reviewed Linux API bindings. Each exception states
//! why the binding needs it and documents the safety conditions at the call.

pub mod v1;
