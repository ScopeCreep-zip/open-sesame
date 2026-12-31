//! The helper exchange carries one bounded record in each direction.
//! Only the envelope types select a decoder or publish encoded bytes.

use dcbor::TryClone;
use sesame_types::v1::GuardedRecord;
use sesame_types::v1::exact::driver::{Carries, Contract, Scope, Stopped};
use sesame_types::v1::exact::identifier::Identifier;
use sesame_types::v1::exact::{self, Decode, DecodeError, Encode, EncodeError, Held, Payload};

use super::service::ServiceEnd;
use super::session::{AttachRequest, AttachToken, StageRequest};
use super::{CallError, HelperErrorCode, HelperRequest, HelperResponse, MAX_MESSAGE_SIZE, Message};

// Private to this module: an envelope has exactly one storage class and
// one ceiling. Nested credentials cannot be sent as standalone records.
trait Envelope: Payload + Encode + Decode {
    /// What the record's shape alone does not hold it to.
    fn validate(&self) -> Result<(), RecordError> {
        Ok(())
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

impl Payload for AttachToken {
    type Storage = ::sesame_types::v1::GuardedRecord;
}

impl Payload for ServiceEnd {
    type Storage = Vec<u8>;
}

impl super::private::Direction for HelperRequest {}
impl super::private::Direction for HelperResponse {}

/// A direction's scope carries that direction's envelope and no other record.
impl<T: super::private::Direction> Carries<T> for Message<T> {}

impl Envelope for HelperRequest {}
impl Envelope for ServiceEnd {}

impl Envelope for HelperResponse {
    /// Only the refusal of an unreadable request lacks its identifier.
    fn validate(&self) -> Result<(), RecordError> {
        if self.request_id.is_none()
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

impl From<EncodeError> for RecordError {
    fn from(error: EncodeError) -> Self {
        match error {
            EncodeError::TooLarge => Self(Failure::OutputTooLarge),
            EncodeError::Allocation(_) | EncodeError::Unavailable => Self::ALLOCATION,
            EncodeError::Codec(_) => Self::INVALID,
        }
    }
}

fn encode<T: Envelope<Storage = GuardedRecord>>(
    scope: &Scope<'_, impl Carries<T>>,
    value: &T,
) -> Result<GuardedRecord, RecordError> {
    value.validate()?;
    Ok(exact::encode_guarded_bounded(scope, value)?)
}

/// A record over its scope's bound is refused by its length, before the
/// codec reads it.
fn bounded<C: Contract>(scope: &Scope<'_, C>, record: &[u8]) -> Result<(), RecordError> {
    if record.len() > scope.bytes() {
        return Err(RecordError(Failure::InputTooLarge));
    }
    Ok(())
}

fn codec(class: DecodeError) -> RecordError {
    RecordError(Failure::Codec(class))
}

/// Construct one valid record and keep it with its owner.
fn hold<T: Envelope, C: Carries<T>>(
    scope: &Scope<'_, C>,
    record: &[u8],
) -> Result<Held<T>, RecordError> {
    bounded(scope, record)?;
    valid(scope.hold::<T>(record))
}

/// [`hold`] for a task: stepped, yielding between slices.
async fn hold_async<T: Envelope, C: Carries<T>>(
    scope: &Scope<'_, C>,
    record: &[u8],
    deadline: impl Future<Output = ()>,
) -> Result<Result<Held<T>, RecordError>, Stopped> {
    if let Err(error) = bounded(scope, record) {
        return Ok(Err(error));
    }
    Ok(valid(scope.hold_async::<T>(record, deadline).await?))
}

fn valid<T: Envelope>(held: Result<Held<T>, DecodeError>) -> Result<Held<T>, RecordError> {
    let held = held.map_err(codec)?;
    held.validate()?;
    Ok(held)
}

impl HelperRequest {
    /// [`Self::encode`] for a task: stepped, yielding between slices.
    pub(super) async fn encode_async(
        &self,
        scope: &Scope<'_, Message<Self>>,
        deadline: impl Future<Output = ()>,
    ) -> Result<Result<GuardedRecord, RecordError>, Stopped> {
        if let Err(error) = self.validate() {
            return Ok(Err(error));
        }
        let encoded = exact::encode_guarded_async(scope, self, deadline).await?;
        Ok(encoded.map_err(RecordError::from))
    }
}

impl HelperResponse {
    /// [`Self::decode`] for a task: stepped, yielding between slices.
    pub(super) async fn decode_async(
        scope: &Scope<'_, Message<Self>>,
        record: &[u8],
        deadline: impl Future<Output = ()>,
    ) -> Result<Result<Held<Self>, RecordError>, Stopped> {
        hold_async(scope, record, deadline).await
    }
}

impl ServiceEnd {
    /// Encode the complete outcome before writing to the hold.
    ///
    /// # Errors
    /// `Stopped` when `deadline` completes first; then an oversized record or
    /// an encoding failure.
    pub async fn encode_async(
        &self,
        scope: &Scope<'_, Self>,
        deadline: impl Future<Output = ()>,
    ) -> Result<Result<Vec<u8>, RecordError>, Stopped> {
        let encoded = exact::encode_bounded_async(scope, self, deadline).await?;
        Ok(encoded.map_err(RecordError::from))
    }

    /// Decode the complete stream after EOF.
    ///
    /// # Errors
    /// `Stopped` when `deadline` completes first; then an oversized,
    /// malformed or trailing record.
    pub async fn decode_async(
        scope: &Scope<'_, Self>,
        record: &[u8],
        deadline: impl Future<Output = ()>,
    ) -> Result<Result<Held<Self>, RecordError>, Stopped> {
        hold_async(scope, record, deadline).await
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
    /// Only the independently guarded outgoing attachment survives: the
    /// decoded handoff is lent for the copy and released with the call.
    ///
    /// # Errors
    /// Refuses incompatible, malformed, trailing and oversized records.
    pub fn decode(scope: &Scope<'_, Self>, record: &[u8]) -> Result<AttachRequest, RecordError> {
        bounded(scope, record)?;
        scope
            .decode(record, |handoff: &Self| AttachRequest::try_from(handoff))
            .map_err(codec)?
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

/// A caller's identifier for one exchange, held to the identifier's rule.
fn correlation(id: &str) -> Result<Identifier, RecordError> {
    if id.len() > MAX_MESSAGE_SIZE {
        return Err(RecordError(Failure::OutputTooLarge));
    }
    let copy = sesame_types::v1::own_text(id).map_err(|_| RecordError::ALLOCATION)?;
    Identifier::new(copy).map_err(|_| RecordError::INVALID)
}

/// The initial answer is a correlated internal refusal. A session may
/// replace it only after reserving its complete encoded representation.
impl TryFrom<&HelperRequest> for HelperResponse {
    type Error = RecordError;

    fn try_from(request: &HelperRequest) -> Result<Self, Self::Error> {
        let request_id = request
            .request_id
            .try_clone()
            .map_err(|_| RecordError::ALLOCATION)?;
        Ok(Self::refusal(Some(request_id), HelperErrorCode::Internal))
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

    /// Decode one request before session admission, and keep it with its
    /// owner: a session reads the operation through the holder.
    ///
    /// # Errors
    /// Refuses an oversized, malformed or trailing record.
    pub fn decode(
        scope: &Scope<'_, Message<Self>>,
        record: &[u8],
    ) -> Result<Held<Self>, RecordError> {
        hold(scope, record)
    }

    pub(super) fn encode(
        &self,
        scope: &Scope<'_, Message<Self>>,
    ) -> Result<GuardedRecord, RecordError> {
        encode(scope, self)
    }
}

impl HelperResponse {
    /// A refusal of the request `request_id` names. Only an undecodable
    /// request has none, and only [`HelperErrorCode::InvalidRequest`]
    /// refuses one.
    #[must_use]
    pub const fn refusal(request_id: Option<Identifier>, code: HelperErrorCode) -> Self {
        Self {
            request_id,
            result: super::HelperResult::Error(super::HelperError { code }),
        }
    }

    /// Whether this answers the request sent under `request_id`, byte for
    /// byte.
    #[must_use]
    pub fn answers(&self, request_id: &str) -> bool {
        self.request_id
            .as_ref()
            .is_some_and(|echoed| echoed.as_str() == request_id)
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
    ) -> Result<Held<Self>, RecordError> {
        hold(scope, record)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use sesame_types::v1::exact::driver::Governance;
    use sesame_types::v1::exact::test_seams::finished;

    /// `[11, {}]`: a listing of leases, which asks nothing.
    const LIST: &[u8] = &[0x82, 0x0b, 0xa0];
    /// `[14, {0: 20}]` and `[14, {0: 19}]`: the refusals `InvalidRequest`
    /// and `Internal`.
    const UNREADABLE: &[u8] = &[0x82, 0x0e, 0xa1, 0x00, 0x14];
    const INTERNAL: &[u8] = &[0x82, 0x0e, 0xa1, 0x00, 0x13];

    /// `{0: h'id', 1: body}`, or `{1: body}` for no identifier.
    pub(crate) fn envelope(id: Option<&[u8]>, body: &[u8]) -> Vec<u8> {
        let mut wire = Vec::new();
        match id {
            Some(id) => {
                wire.extend([0xa2, 0x00, 0x40 | u8::try_from(id.len()).unwrap()]);
                wire.extend(id);
            }
            None => wire.push(0xa1),
        }
        wire.push(0x01);
        wire.extend(body);
        wire
    }

    #[test]
    fn only_an_unreadable_request_can_lack_correlation() {
        let owner = Governance::start();
        // A request with an empty identifier, one with a control character,
        // and one with none.
        for id in [Some(&b""[..]), Some(b"r\0"), None] {
            assert_eq!(
                HelperRequest::decode(&owner.scope(), &envelope(id, LIST)).unwrap_err(),
                RecordError::INVALID
            );
        }
        // `[11, {0: []}]`: no leases.
        let leases = [0x82, 0x0b, 0xa1, 0x00, 0x80];
        for wire in [
            envelope(None, INTERNAL),
            envelope(None, &leases),
            envelope(Some(b""), UNREADABLE),
            envelope(Some(b"r\n"), UNREADABLE),
        ] {
            assert_eq!(
                HelperResponse::decode(&owner.scope(), &wire).unwrap_err(),
                RecordError::INVALID,
                "{wire:02x?}"
            );
        }
        let missing = envelope(None, UNREADABLE);
        let refusal = HelperResponse::decode(&owner.scope(), &missing).unwrap();
        assert!(!refusal.answers(""));
        assert_eq!(refusal.encode(&owner.scope()).unwrap().as_ref(), missing);
        let invalid = HelperResponse::refusal(None, HelperErrorCode::Internal);
        assert_eq!(
            invalid.encode(&owner.scope()).unwrap_err(),
            RecordError::INVALID
        );
        // An identifier is echoed in its own spelling, never composed.
        let spelled = "e\u{301}\"";
        let request = envelope(Some(spelled.as_bytes()), LIST);
        let decoded = HelperRequest::decode(&owner.scope(), &request).unwrap();
        let response = HelperResponse::try_from(&*decoded).unwrap();
        drop(decoded);
        assert!(response.answers(spelled));
        assert!(!response.answers("é\""));
        assert_eq!(
            response.encode(&owner.scope()).unwrap().as_ref(),
            envelope(Some(spelled.as_bytes()), INTERNAL)
        );
    }

    #[test]
    fn a_caller_s_identifier_is_held_to_the_rule_before_anything_is_sent() {
        for refused in ["", "r\0", "r\u{85}"] {
            assert_eq!(correlation(refused).unwrap_err(), RecordError::INVALID);
        }
        assert_eq!(correlation("r 1").unwrap().as_str(), "r 1");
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
        for (error, class) in [
            (EncodeError::TooLarge, "record exceeds size limit"),
            (EncodeError::Unavailable, "record allocation refused"),
        ] {
            assert_eq!(RecordError::from(error).class(), class);
        }
        // `[1, {0: 1, 0: 2}]`: a status stated twice.
        let owner = Governance::start();
        let twice = [0x82, 0x01, 0xa2, 0x00, 0x01, 0x00, 0x02];
        let scope = owner.scope();
        let refused = finished(ServiceEnd::decode_async(
            &scope,
            &twice,
            std::future::pending(),
        ));
        assert_eq!(refused.unwrap().unwrap_err(), RecordError::INVALID);
    }
}
