//! Authenticated request frames.
//!
//! An [`AuthenticatedFrame`] is one complete protocol message whose
//! provenance a platform transport has already proven: on macOS, a
//! received XPC dictionary that passed the peer requirement and
//! message-scoped Security.framework validation; on Linux, one
//! `SOCK_SEQPACKET` record whose `SCM_PIDFD` names the admitted
//! connector. Only `crate::v1::transport` can construct one, so
//! [`crate::v1::session::Session::handle`] cannot be fed
//! unauthenticated bytes by production code.

/// One complete, provenance-checked request message.
pub struct AuthenticatedFrame<'record> {
    bytes: &'record [u8],
}

impl std::fmt::Debug for AuthenticatedFrame<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[REDACTED; {} bytes]", self.len())
    }
}

impl<'record> AuthenticatedFrame<'record> {
    /// Wrap bytes whose provenance the calling transport has proven.
    pub(in crate::v1::transport) const fn from_authenticated(bytes: &'record [u8]) -> Self {
        Self { bytes }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[cfg(test)]
impl<'record> AuthenticatedFrame<'record> {
    /// Test-only construction for session tests.
    pub(crate) const fn for_test(bytes: &'record [u8]) -> Self {
        Self::from_authenticated(bytes)
    }
}
