//! The audit log: an append-only history of signed, hash-linked records.
//!
//! - [`attestation`]: the writer's and the custodian's signing authorities.
//!   The records they attest (a history's signed origin, signed checkpoints
//!   of its head, the custodian's acknowledgement of a checkpoint) are
//!   `sesame_types::v1`'s, which the custodian and every verifier name.
//! - [`history`]: replay of a history against its origin and an
//!   independently retained checkpoint.
//! - [`writer`]: the one writer. A record is committed when it is durable and
//!   custody has acknowledged its checkpoint, in that order.
//! - [`custody`]: the custodian's durable checkpoint journal.
//! - [`recovery`]: reopening a log file against the retained checkpoint,
//!   preserving bytes beyond it before removing them.
//! - [`receipt`]: proof that one record is committed.
//! - `provisioned` (Unix): the installation trust, genesis and signing seed
//!   an installation is provisioned with, in its configuration directory
//!   under custody.
//! - `remote` (Linux, macOS): custody as the writer and every verifier ask
//!   it of the storage helper, as its own request
//!   (`sesame_storage_protocol::v1::HelperOperation::AuditCustody`).
//! - `installed` (Linux, macOS): the custody an installation was
//!   provisioned with, the helper's or the account's own, and the system
//!   journal's witness of each checkpoint.

pub mod attestation;
pub mod custody;
pub mod history;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod installed;
#[cfg(unix)]
pub mod provisioned;
pub mod receipt;
pub mod recovery;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod remote;
pub mod writer;
