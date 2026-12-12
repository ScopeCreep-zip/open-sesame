//! Exact macOS 26 team-identity peer requirement.
//!
//! `xpc_peer_requirement_create_team_identity(signing_id)` requires the
//! peer to carry exactly `signing_id` and the same Team ID as this process
//! (`peer_requirement.h` 98-130). It is installed once on an inactive
//! connection through `connection::Connection::require_peer` and matched
//! explicitly against every received message (211-237).
//!
//! Only team identity is exposed: platform identity, entitlement, LWCR,
//! and textual requirements are not product policy and have no safe
//! constructor here.

#![forbid(unsafe_code)]

use std::ffi::CString;

use super::raw::{BorrowedObject, RawPeerRequirement};

/// A failed requirement construction or match.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PeerRequirementError {
    #[error("signing identifier contains NUL")]
    InvalidIdentifier,
    #[error("peer requirement could not be created: {0}")]
    Create(String),
    #[error("received message does not satisfy the peer requirement: {0}")]
    Mismatch(String),
}

/// Owned exact team-identity requirement.
#[derive(Debug)]
pub(crate) struct PeerRequirement(RawPeerRequirement);

impl PeerRequirement {
    /// Exact signing identifier with this process's Team ID.
    pub(crate) fn team_identity(signing_identifier: &str) -> Result<Self, PeerRequirementError> {
        let identifier = CString::new(signing_identifier)
            .map_err(|_| PeerRequirementError::InvalidIdentifier)?;
        RawPeerRequirement::team_identity(&identifier)
            .map(Self)
            .map_err(PeerRequirementError::Create)
    }

    pub(crate) const fn raw(&self) -> &RawPeerRequirement {
        &self.0
    }

    /// Match a received message.
    pub(crate) fn match_received(
        &self,
        message: BorrowedObject<'_>,
    ) -> Result<(), PeerRequirementError> {
        self.0
            .matches(message)
            .map_err(PeerRequirementError::Mismatch)
    }
}
