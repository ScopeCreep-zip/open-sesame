//! Public-libxpc workspace-helper transport for macOS 26+.
//!
//! The largest record of the protocol spoken over it is the caller's to
//! state ([`LibXpcClient::installed`], [`LibXpcListener::run_installed`]):
//! the protocol is the product's, not this crate's.

mod code_identity;
mod connection;
mod diagnostic;
mod ffi;
mod listener;
mod message;
mod peer_requirement;
mod raw;
mod transport;
mod worker;

pub use listener::{
    AuthenticatedRecordHandler, ConnectionFactory, LibXpcListener, ListenerError,
    MacOsAdmissionEvidence,
};
pub use transport::{LibXpcClient, WorkerError, WorkerFailureKind, XpcTransportError};
