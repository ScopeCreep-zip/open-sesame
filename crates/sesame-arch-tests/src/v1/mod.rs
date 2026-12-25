//! Independent implementation generation one of the architecture checker.

pub mod anti_seams;
pub mod binary_composition;
mod bindings;
pub mod check;
pub mod dependency_graph;
pub mod diagnostic;
pub mod executable_references;
pub mod generation;
pub mod inventory;
pub mod manifest;
pub mod metadata;
pub mod roles;
pub mod source_graph;
pub mod source_wiring;
pub mod targets;

pub use check::{CheckReport, check_repository};
pub use diagnostic::{Diagnostic, InspectionError};
