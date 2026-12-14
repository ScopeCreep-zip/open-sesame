//! Workspace directory convention, git operations, and discovery for Open Sesame.
//!
//! The implementation is in versioned modules. A consumer names the
//! generation it depends on (`sesame_workspace::v1::WorkspaceError`); the
//! crate root exports nothing else.
#![forbid(unsafe_code)]

pub mod v1;
