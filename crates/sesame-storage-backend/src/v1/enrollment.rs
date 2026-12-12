//! The enrollment a backend records and reads, as a contract.
//!
//! An enrollment names the one volume the boot mounter is authorized to
//! mount and where. A backend that establishes a volume's identity
//! records it; the same backend reads it back as the identity it manages.
//! The store that keeps the record (its place, its custody, its file
//! form) is not the backend's: the backend holds this contract, the
//! store implements it, and the helper hands the store to the backend.

use std::path::PathBuf;

use sesame_storage_types::v1::identity::StorageIdentity;

use super::BackendError;

/// The volume a host is enrolled to mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledVolume {
    /// The volume's stable identity. Never a label or a device node.
    pub identity: StorageIdentity,
    /// The display label at enrollment. A hint for people; never used to
    /// select a volume.
    pub label: String,
    pub mount_point: PathBuf,
}

/// The durable record of the enrolled volume.
pub trait EnrollmentRecord: Send + Sync + 'static {
    /// The enrolled volume, or `None` where none is recorded. A host on
    /// which the record's place does not exist yet has none.
    ///
    /// # Errors
    ///
    /// The record exists and cannot be read or is not a valid
    /// enrollment. Never absence.
    fn load(&self) -> Result<Option<EnrolledVolume>, BackendError>;

    /// Durably record `volume` as the enrolled volume, replacing any
    /// earlier record.
    ///
    /// # Errors
    ///
    /// The record is not written. An earlier record stands.
    fn record(&self, volume: &EnrolledVolume) -> Result<(), BackendError>;

    /// Durably remove the record, so that the host is enrolled to no
    /// volume. A host with no record is left as it is.
    ///
    /// # Errors
    ///
    /// The record exists and is not removed. It stands.
    fn forget(&self) -> Result<(), BackendError>;

    /// Where the record is kept, for diagnostics only.
    fn location(&self) -> PathBuf;
}
