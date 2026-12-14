//! Validated workspace identity types for Open Sesame.
//!
//! The foundational types that configuration and the workspace engine both
//! consume. No platform dependencies and no Git library dependencies. All
//! types validate on construction and are safe to use in filesystem paths,
//! URL construction, and serialization without further checking.
//!
//! A consumer names the generation it depends on
//! (`sesame_workspace_types::v1::GitHost`); the crate root exports nothing
//! else.
#![forbid(unsafe_code)]

pub mod v1;
