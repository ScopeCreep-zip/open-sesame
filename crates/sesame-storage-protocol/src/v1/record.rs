//! The helper exchange carries one bounded record in each direction.
//! Only the envelope types select a decoder or publish encoded bytes.

use sesame_types::v1::exact::driver::Scope;
use sesame_types::v1::exact::{DecodeError, DecodeOwned, Encode, Payload};
use sesame_types::v1::{GuardedRecord, OutputError, archive};

use super::service::ServiceEnd;
use super::session::{AttachRequest, AttachToken, StageRequest};
use super::{CallError, HelperErrorCode, HelperRequest, HelperResponse, MAX_MESSAGE_SIZE, Message};

// Private to this module: an envelope has exactly one storage class and
// one ceiling. Nested credentials cannot be sent as standalone records.
trait Envelope: archive::Record + Encode + DecodeOwned {
    fn validate(&self) -> Result<(), RecordError> {
        Ok(())
    }

    fn checked(self) -> Result<Self, RecordError> {
        self.validate()?;
        Ok(self)
    }
}

impl Payload for HelperRequest {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

impl Payload for HelperResponse {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

impl Payload for StageRequest {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

impl Payload for super::session::AttachToken {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

impl super::private::Direction for HelperRequest {}
impl super::private::Direction for HelperResponse {}

impl archive::Record for HelperRequest {
    type Limits = Message<Self>;
}

impl archive::Record for HelperResponse {
    type Limits = Message<Self>;
}

impl Envelope for HelperRequest {}
impl Envelope for HelperResponse {
    fn validate(&self) -> Result<(), RecordError> {
        if self.request_id.is_empty()
            && !matches!(
                self.result,
                super::HelperResult::Error(super::HelperError {
                    code: HelperErrorCode::InvalidRequest
                })
            )
        {
            return Err(RecordError::INVALID);
        }
        Ok(())
    }
}

impl Envelope for StageRequest {
    fn validate(&self) -> Result<(), RecordError> {
        if self.protocol_version != super::PROTOCOL_VERSION {
            return Err(RecordError(Failure::Codec(DecodeError::Unsupported)));
        }
        Ok(())
    }
}

impl Payload for ServiceEnd {
    type Storage = Vec<u8>;
}

impl Envelope for ServiceEnd {
    fn validate(&self) -> Result<(), RecordError> {
        match self {
            Self::Exited { status: 0 } => Err(RecordError::INVALID),
            Self::Success | Self::Exited { .. } | Self::Failed { .. } => Ok(()),
        }
    }
}

/// A record failure contains no input, field names or codec diagnostics.
///
/// ```compile_fail,E0599
/// use sesame_storage_protocol::v1::RecordError;
/// fn classify(error: RecordError) -> bool {
///     matches!(error, RecordError::Invalid)
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.class())]
pub struct RecordError(Failure);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    InputTooLarge,
    OutputTooLarge,
    Codec(DecodeError),
}

impl RecordError {
    pub(super) const INVALID: Self = Self(Failure::Codec(DecodeError::Malformed));
    const ALLOCATION: Self = Self(Failure::Codec(DecodeError::LocalResource));

    #[must_use]
    pub const fn codec_class(self) -> DecodeError {
        match self.0 {
            Failure::InputTooLarge => DecodeError::Malformed,
            Failure::OutputTooLarge => DecodeError::LocalResource,
            Failure::Codec(kind) => kind,
        }
    }

    pub(super) fn request<E>(self) -> CallError<E> {
        match self.0 {
            Failure::InputTooLarge | Failure::OutputTooLarge => CallError::RequestTooLarge,
            Failure::Codec(DecodeError::LocalResource) => {
                CallError::Framing("request allocation refused")
            }
            Failure::Codec(
                DecodeError::Malformed
                | DecodeError::Trailing
                | DecodeError::Unsupported
                | DecodeError::DepthLimit,
            ) => CallError::Framing("encoding request failed"),
        }
    }

    pub(super) fn response<E>(self) -> CallError<E> {
        match self.0 {
            Failure::InputTooLarge | Failure::OutputTooLarge => CallError::ResponseTooLarge,
            Failure::Codec(DecodeError::Trailing) => {
                CallError::Framing("trailing data after response")
            }
            Failure::Codec(DecodeError::Malformed) => {
                CallError::Framing("decoding response failed")
            }
            Failure::Codec(DecodeError::Unsupported) => {
                CallError::Framing("unsupported response schema")
            }
            Failure::Codec(DecodeError::DepthLimit) => {
                CallError::Framing("response nesting limit exceeded")
            }
            Failure::Codec(DecodeError::LocalResource) => {
                CallError::Framing("response allocation refused")
            }
        }
    }

    /// Stable diagnostic label, independent of the rejected payload.
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self.0 {
            Failure::InputTooLarge | Failure::OutputTooLarge => "record exceeds size limit",
            Failure::Codec(DecodeError::LocalResource) => "record allocation refused",
            Failure::Codec(DecodeError::Malformed) => "malformed record",
            Failure::Codec(DecodeError::Trailing) => "trailing data after record",
            Failure::Codec(DecodeError::Unsupported) => "unsupported record schema",
            Failure::Codec(DecodeError::DepthLimit) => "record nesting limit exceeded",
        }
    }

    /// Local resource failure closes the connection without blaming the peer.
    #[must_use]
    pub const fn request_refusal(self) -> Option<HelperErrorCode> {
        match self.codec_class() {
            DecodeError::Malformed
            | DecodeError::Trailing
            | DecodeError::Unsupported
            | DecodeError::DepthLimit => Some(HelperErrorCode::InvalidRequest),
            DecodeError::LocalResource => None,
        }
    }
}

fn encode<T: Envelope<Storage = GuardedRecord>>(
    scope: &Scope<'_, T::Limits>,
    value: &T,
) -> Result<GuardedRecord, RecordError> {
    value.validate()?;
    archive::encode_guarded(scope, value).map_err(|kind| match kind {
        archive::GuardedError::TooLarge => RecordError(Failure::OutputTooLarge),
        archive::GuardedError::Allocation(_) => RecordError::ALLOCATION,
        archive::GuardedError::Invalid => RecordError::INVALID,
    })
}

impl From<archive::PublicError> for RecordError {
    fn from(error: archive::PublicError) -> Self {
        match error {
            archive::PublicError::Output(OutputError::TooLarge) => Self(Failure::OutputTooLarge),
            archive::PublicError::Output(OutputError::Allocation(_)) => Self::ALLOCATION,
            archive::PublicError::Invalid(_) => Self::INVALID,
        }
    }
}

fn read<T: Envelope>(scope: &Scope<'_, T::Limits>, record: &[u8]) -> Result<T, RecordError> {
    archive::decode_record(scope, record).map_err(|error| match error {
        archive::InputError::TooLarge => RecordError(Failure::InputTooLarge),
        archive::InputError::Codec(class) => RecordError(Failure::Codec(class)),
    })
}

impl ServiceEnd {
    /// Encode the complete outcome before writing to the hold.
    ///
    /// # Errors
    /// Refuses a zero failure status, oversized record or encoding failure.
    pub fn encode(&self, scope: &Scope<'_, Self>) -> Result<Vec<u8>, RecordError> {
        self.validate()?;
        archive::encode_public(scope, self).map_err(Into::into)
    }

    /// Decode the complete stream after EOF.
    ///
    /// # Errors
    /// Refuses oversized, malformed or trailing records and zero failure status.
    pub fn decode(scope: &Scope<'_, Self>, record: &[u8]) -> Result<Self, RecordError> {
        read::<Self>(scope, record)?.checked()
    }
}

impl StageRequest {
    /// Encode a current handoff into one wipe-guarded payload.
    ///
    /// # Errors
    /// Refuses incompatible versions, oversized payloads and encoding failures.
    pub fn encode(&self, scope: &Scope<'_, Self>) -> Result<GuardedRecord, RecordError> {
        encode(scope, self)
    }

    /// Release the handoff credential before opening the helper connection.
    /// Only the independently guarded outgoing attachment survives.
    ///
    /// # Errors
    /// Refuses incompatible, malformed, trailing and oversized records.
    pub fn decode(scope: &Scope<'_, Self>, record: &[u8]) -> Result<AttachRequest, RecordError> {
        let handoff: Self = read(scope, record)?;
        AttachRequest::try_from(&handoff)
    }
}

impl TryFrom<&StageRequest> for AttachRequest {
    type Error = RecordError;

    fn try_from(handoff: &StageRequest) -> Result<Self, Self::Error> {
        handoff.validate()?;
        let AttachRequest { lease, token } = &handoff.attach;
        Ok(Self {
            lease: *lease,
            token: AttachToken::try_generate(|destination| {
                destination.copy_from_slice(token.as_bytes());
                Ok::<_, RecordError>(())
            })?,
        })
    }
}

fn correlation(id: &str) -> Result<String, RecordError> {
    if id.len() > MAX_MESSAGE_SIZE {
        return Err(RecordError(Failure::OutputTooLarge));
    }
    sesame_types::v1::exact::identifier::admit(id).map_err(|_| RecordError::INVALID)?;
    sesame_types::v1::own_text(id).map_err(|_| RecordError::ALLOCATION)
}

/// The initial answer is a correlated internal refusal. A session may
/// replace it only after reserving its complete encoded representation.
impl TryFrom<&HelperRequest> for HelperResponse {
    type Error = RecordError;

    fn try_from(request: &HelperRequest) -> Result<Self, Self::Error> {
        Ok(Self::refusal(
            correlation(&request.request_id)?,
            HelperErrorCode::Internal,
        ))
    }
}

impl HelperRequest {
    pub(super) fn correlated(
        id: &str,
        operation: super::HelperOperation,
    ) -> Result<Self, RecordError> {
        Ok(Self {
            request_id: correlation(id)?,
            operation,
        })
    }

    /// Decode one request before session admission.
    ///
    /// # Errors
    /// Refuses an oversized, malformed or trailing record.
    pub fn decode(scope: &Scope<'_, Message<Self>>, record: &[u8]) -> Result<Self, RecordError> {
        read::<Self>(scope, record)?.checked()
    }

    pub(super) fn encode(
        &self,
        scope: &Scope<'_, Message<Self>>,
    ) -> Result<GuardedRecord, RecordError> {
        encode(scope, self)
    }
}

impl HelperResponse {
    /// Only an undecodable request lacks a correlation identifier.
    #[must_use]
    pub fn refusal(request_id: String, code: HelperErrorCode) -> Self {
        Self {
            request_id,
            result: super::HelperResult::Error(super::HelperError { code }),
        }
    }

    /// Keep the wipe guard through the transport's last use.
    ///
    /// # Errors
    /// Refuses allocation failure, invalid encoding or a record over either bound.
    pub fn encode(&self, scope: &Scope<'_, Message<Self>>) -> Result<GuardedRecord, RecordError> {
        encode(scope, self)
    }

    pub(super) fn decode(
        scope: &Scope<'_, Message<Self>>,
        record: &[u8],
    ) -> Result<Self, RecordError> {
        read::<Self>(scope, record)?.checked()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::exact::driver::Governance;

    #[test]
    fn only_an_unreadable_request_can_lack_correlation() {
        let owner = Governance::start();
        for bytes in [
            br#"{"request_id":"","operation":{"ListLeases":{}}}"#.as_slice(),
            br#"{"request_id":"r\u0000","operation":{"ListLeases":{}}}"#,
        ] {
            assert_eq!(
                HelperRequest::decode(&owner.scope(), bytes).unwrap_err(),
                RecordError::INVALID
            );
        }
        for bytes in [
            br#"{"request_id":"","result":{"Error":{"code":"Internal"}}}"#.as_slice(),
            br#"{"request_id":"","result":{"Leases":{"leases":[]}}}"#,
            br#"{"request_id":"r\n","result":{"Error":{"code":"InvalidRequest"}}}"#,
        ] {
            assert_eq!(
                HelperResponse::decode(&owner.scope(), bytes).unwrap_err(),
                RecordError::INVALID
            );
        }
        let missing = br#"{"request_id":"","result":{"Error":{"code":"InvalidRequest"}}}"#;
        let refusal = HelperResponse::decode(&owner.scope(), missing).unwrap();
        assert_eq!(refusal.encode(&owner.scope()).unwrap().as_ref(), missing);
        let invalid = HelperResponse::refusal(String::new(), HelperErrorCode::Internal);
        assert_eq!(
            invalid.encode(&owner.scope()).unwrap_err(),
            RecordError::INVALID
        );
        let request = br#"{"request_id":"e\u0301\"","operation":{"ListLeases":{}}}"#;
        let decoded = HelperRequest::decode(&owner.scope(), request).unwrap();
        let response = HelperResponse::try_from(&decoded).unwrap();
        drop(decoded);
        assert_eq!(response.request_id, "e\u{301}\"");
        assert_ne!(response.request_id, "é\"");
    }

    #[test]
    fn peer_refusals_are_fixed_and_local_exhaustion_is_not_a_peer_error() {
        for (error, class, refusal) in [
            (
                RecordError(Failure::InputTooLarge),
                "record exceeds size limit",
                Some(HelperErrorCode::InvalidRequest),
            ),
            (
                RecordError(Failure::OutputTooLarge),
                "record exceeds size limit",
                None,
            ),
            (
                RecordError::INVALID,
                "malformed record",
                Some(HelperErrorCode::InvalidRequest),
            ),
            (
                RecordError(Failure::Codec(DecodeError::Trailing)),
                "trailing data after record",
                Some(HelperErrorCode::InvalidRequest),
            ),
            (
                RecordError(Failure::Codec(DecodeError::Unsupported)),
                "unsupported record schema",
                Some(HelperErrorCode::InvalidRequest),
            ),
            (
                RecordError(Failure::Codec(DecodeError::DepthLimit)),
                "record nesting limit exceeded",
                Some(HelperErrorCode::InvalidRequest),
            ),
            (RecordError::ALLOCATION, "record allocation refused", None),
        ] {
            let cause: &dyn std::error::Error = &error;
            assert_eq!(cause.to_string(), class);
            assert_eq!(error.class(), class);
            assert_eq!(error.request_refusal(), refusal);
            assert_eq!(
                error.codec_class() == DecodeError::LocalResource,
                refusal.is_none()
            );
        }
        let record = br#"{"Exited":{"status":1,"st\u0061tus":2}}"#;
        let owner = Governance::start();
        assert_eq!(
            ServiceEnd::decode(&owner.scope(), record),
            Err(RecordError::INVALID)
        );
    }

    #[test]
    fn a_record_ends_after_one_value_and_json_whitespace() {
        let owner = Governance::start();
        let scope = owner.scope::<ServiceEnd>();
        let mut bytes = b"\"Success\" \r\n".to_vec();
        bytes.resize(scope.bytes(), b' ');
        assert_eq!(ServiceEnd::decode(&scope, &bytes), Ok(ServiceEnd::Success));
        bytes.push(b' ');
        assert_eq!(
            ServiceEnd::decode(&scope, &bytes),
            Err(RecordError(Failure::InputTooLarge))
        );
        assert_eq!(
            ServiceEnd::decode(&scope, br#""Success" false"#),
            Err(RecordError(Failure::Codec(DecodeError::Trailing)))
        );
        assert_eq!(
            ServiceEnd::decode(&scope, b"tru"),
            Err(RecordError::INVALID)
        );
    }

    #[test]
    fn changed_output_length_is_malformed_in_both_directions() {
        #[derive(serde::Deserialize)]
        struct Changing(std::cell::Cell<bool>);
        impl Payload for Changing {
            type Storage = GuardedRecord;
        }
        impl Envelope for Changing {}
        impl sesame_types::v1::exact::driver::Contract for Changing {
            const BYTES: usize = 16;
        }
        impl serde::Serialize for Changing {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let long = self.0.replace(!self.0.get());
                serializer.serialize_str(if long { "long" } else { "x" })
            }
        }
        for long in [true, false] {
            let error = encode(
                &Governance::start().scope(),
                &Changing(std::cell::Cell::new(long)),
            )
            .unwrap_err();
            assert_eq!(error, RecordError::INVALID);
            assert_eq!(error.codec_class(), DecodeError::Malformed);
        }
    }

    #[test]
    fn failure_after_a_prefix_never_publishes_it() {
        #[derive(serde::Deserialize)]
        struct Refused;
        impl Payload for Refused {
            type Storage = GuardedRecord;
        }
        impl Envelope for Refused {}
        impl sesame_types::v1::exact::driver::Contract for Refused {
            const BYTES: usize = 1024;
        }
        impl serde::Serialize for Refused {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeSeq;
                let mut sequence = serializer.serialize_seq(None)?;
                sequence.serialize_element(&"x".repeat(700))?;
                Err(serde::ser::Error::custom("private marker"))
            }
        }
        let owner = Governance::start();
        let scope = owner.scope::<Refused>();
        assert_eq!(encode(&scope, &Refused).unwrap_err(), RecordError::INVALID);
        let error = encode(&scope.within_transport(512), &Refused).unwrap_err();
        assert_eq!(error.codec_class(), DecodeError::LocalResource);
        assert_eq!(error.request_refusal(), None);
    }
}
