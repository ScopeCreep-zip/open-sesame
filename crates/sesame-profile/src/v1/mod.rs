//! Profile state, context-driven activation, profile transitions, and the
//! audit log.

pub mod audit;
pub mod context;
mod model;
pub mod transition;

pub use context::ContextEngine;
pub use model::{
    AuditAction, AuditEntry, AuditPredecessor, ContextSignal, IsolatedResource, OperationName,
    OrganizationDomain, ProfileState, Refused,
};
