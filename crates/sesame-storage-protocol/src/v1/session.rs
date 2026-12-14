//! Lease issuance, listing, and stage attachment messages.
//!
//! A lease is held by a descriptor, not a secret: the helper's reply to
//! [`IssueLeaseRequest`] carries one, and the hold ends when the last
//! process holding it closes it, whatever ended that process. The stage
//! receives the attach token, never the hold. Process and workload
//! identities are derived by the helper from the stage's own authenticated
//! connection.

use std::fmt;
use std::time::SystemTime;

use serde::{Deserialize, Deserializer, Serialize};
use sesame_storage_types::v1::ids::IdempotencyKey;
use sesame_storage_types::v1::session::{LeaseReference, SessionStatus};

/// Attachment messages have a smaller bound than reconciliation messages.
pub const MAX_ATTACH_MESSAGE_SIZE: usize = 16 * 1024;

/// Private CLI-to-stage handoff, never a helper wire envelope.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageRequest {
    pub protocol_version: u32,
    pub attach: AttachRequest,
}

/// Single-use stage credential. Issuance, expiry, and consumption are helper
/// responsibilities; constructing this representation grants no authority.
/// It travels inside the issue reply and the stage handoff only, so it is
/// serialized; its `Debug` never shows it.
#[derive(Clone, Serialize, zeroize::ZeroizeOnDrop)]
#[serde(transparent)]
pub struct AttachToken([u8; 32]);

impl AttachToken {
    #[must_use]
    pub const fn from_entropy(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for AttachToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AttachToken([REDACTED])")
    }
}

impl<'de> Deserialize<'de> for AttachToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        <[u8; 32]>::deserialize(deserializer)
            .map(Self)
            .map_err(|_| serde::de::Error::custom("invalid attach credential"))
    }
}

/// Ask for a lease. The key is the caller's name for it: the lease is
/// issued once under a key, and a second issuance under the same key is
/// refused, so a caller that lost the reply never holds two.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueLeaseRequest {
    pub idempotency_key: IdempotencyKey,
}

/// The lease issued. The record carrying this reply also carries the
/// hold: one descriptor, which the caller keeps open for as long as it
/// holds the lease and passes to whatever must hold it with it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueLeaseResponse {
    pub lease: LeaseReference,
    pub token: AttachToken,
    pub status: SessionStatus,
}

/// List the leases the asker holds; every lease for the administrator.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListLeasesRequest {}

/// One lease as its record holds it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseSummary {
    pub lease: LeaseReference,
    pub status: SessionStatus,
    pub issued_at: SystemTime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListLeasesResponse {
    pub leases: Vec<LeaseSummary>,
}

/// Attachment intent, with no caller-supplied PID, cgroup, or mount path.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachRequest {
    pub lease: LeaseReference,
    pub token: AttachToken,
}

/// Returned only after the helper durably records verified stage membership.
/// Clients still validate the status and exact lease before proceeding.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachResponse {
    pub lease: LeaseReference,
    pub status: SessionStatus,
}
