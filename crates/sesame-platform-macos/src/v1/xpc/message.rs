//! Strict one-field record dictionary.
//!
//! Every request and reply is an XPC dictionary with exactly one entry,
//! `"record"`, holding the complete protocol message as data of one byte
//! up to the transport's largest record. Count one plus successful typed
//! retrieval under `"record"` proves there is no other entry. Any other
//! shape is rejected before bytes reach a decoder.
//!
//! The largest record is the caller's: the protocol spoken over the
//! transport belongs to the product, not to this platform crate.

#![forbid(unsafe_code)]

use std::ffi::CStr;

use super::raw::{BorrowedObject, RawObject, XpcKind};

const RECORD_KEY: &CStr = c"record";

/// Why a dictionary is not a valid record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordShapeError {
    #[error("message is {0:?}, not a dictionary")]
    NotDictionary(XpcKindName),
    #[error("dictionary has {0} entries; exactly one is required")]
    EntryCount(usize),
    #[error("dictionary has no data under \"record\"")]
    MissingRecord,
    #[error("record is {len} bytes; 1..={largest} are allowed")]
    Size { len: usize, largest: usize },
    #[error("XPC could not allocate a dictionary")]
    Allocation,
}

/// Public mirror of the crate-private object kind, for error reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XpcKindName {
    Error,
    Connection,
    Data,
    String,
    RichError,
    Other,
}

const fn kind_name(kind: XpcKind) -> XpcKindName {
    match kind {
        // Dictionaries never reach this conversion.
        XpcKind::Dictionary | XpcKind::Other => XpcKindName::Other,
        XpcKind::Error => XpcKindName::Error,
        XpcKind::Connection => XpcKindName::Connection,
        XpcKind::Data => XpcKindName::Data,
        XpcKind::String => XpcKindName::String,
        XpcKind::RichError => XpcKindName::RichError,
    }
}

/// Whether a record of `len` bytes is one byte up to `largest`.
fn check_len(len: usize, largest: usize) -> Result<(), RecordShapeError> {
    if (1..=largest).contains(&len) {
        Ok(())
    } else {
        Err(RecordShapeError::Size { len, largest })
    }
}

/// A new request dictionary carrying `record`, of at most `largest` bytes.
pub(crate) fn encode_request(record: &[u8], largest: usize) -> Result<RawObject, RecordShapeError> {
    check_len(record.len(), largest)?;
    RawObject::dictionary_with_data(RECORD_KEY, record).ok_or(RecordShapeError::Allocation)
}

/// A reply dictionary for `request` carrying `record`, of at most
/// `largest` bytes.
pub(crate) fn encode_reply(
    request: BorrowedObject<'_>,
    record: &[u8],
    largest: usize,
) -> Result<RawObject, RecordShapeError> {
    check_len(record.len(), largest)?;
    RawObject::reply_with_data(request, RECORD_KEY, record).ok_or(RecordShapeError::Allocation)
}

/// Validate the record shape of `message` and return its bytes, of at most
/// `largest`, borrowed from the message. Callers copy only after
/// authentication.
pub(crate) fn record(
    message: BorrowedObject<'_>,
    largest: usize,
) -> Result<&[u8], RecordShapeError> {
    let kind = message.kind();
    if kind != XpcKind::Dictionary {
        return Err(RecordShapeError::NotDictionary(kind_name(kind)));
    }
    let count = message.dictionary_count();
    if count != 1 {
        return Err(RecordShapeError::EntryCount(count));
    }
    let bytes = message
        .dictionary_data(RECORD_KEY)
        .ok_or(RecordShapeError::MissingRecord)?;
    check_len(bytes.len(), largest)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_is_one_byte_up_to_the_transports_largest() {
        assert_eq!(check_len(1, 8), Ok(()));
        assert_eq!(check_len(8, 8), Ok(()));
        assert_eq!(
            check_len(0, 8),
            Err(RecordShapeError::Size { len: 0, largest: 8 })
        );
        assert_eq!(
            check_len(9, 8),
            Err(RecordShapeError::Size { len: 9, largest: 8 })
        );
    }
}
