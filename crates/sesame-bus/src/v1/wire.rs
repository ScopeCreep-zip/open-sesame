//! A bus message as the bytes a session carries.
//!
//! The session carries a payload it gives no meaning. Each of open-sesame's
//! four message types (`Request`, `Carried`, `Reply`, `Event`) is carried by its own
//! call of the transport, so a payload's type is known from how it came
//! and nothing in the bytes says which it is: a request's bytes are decoded
//! as a request and as nothing else.

use dcbor::bounded::encoding::TransferableSchema;
use dcbor::bounded::governance::Inspected;
use sesame_types::v1::exact::driver::{
    Carries, Contract, Governance, Scope, Stopped, TransportCeiling,
};
use sesame_types::v1::exact::{self, Classified, Encoded, Held};
use sesame_types::v1::{Event, Reply, Request};
use tokio::time::{Instant, sleep_until};

use super::carried::{Asker, Carried};

/// Each direction has a distinct grant under Rekindle's single message limit.
pub struct Frame<M>(std::marker::PhantomData<fn() -> M>);

impl Frame<Event> {
    /// Budget for a single publication or subscription decode, independent of RPCs.
    pub(super) const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
}

impl<M: Message> TransportCeiling for Frame<M> {
    const MESSAGE_BYTES: u32 = rekindle_transport_ipc::v4::wire::constants::MAX_MESSAGE_LEN;
}

impl<M: Message> Contract for Frame<M> {
    const BYTES: usize = <Self as TransportCeiling>::LIMIT;
}

impl<M: Message> Carries<M> for Frame<M> {}

/// A request the hub inspected, in the envelope of its asker: the bytes that
/// were checked are the bytes that are carried.
impl Carries<Carried<&Inspected<'_, Request>, &Asker>> for Frame<Carried> {}

mod sealed {
    pub trait Message {}
}

/// The four transport payloads.
///
/// ```compile_fail,E0277
/// use sesame_bus::v1::wire::Frame;
/// use sesame_types::v1::exact::driver::Governance;
/// let _ = Governance::start().scope::<Frame<u64>>();
/// ```
pub trait Message: sealed::Message + Classified + TransferableSchema + exact::Decode {
    /// What the message is, for the reader of an error about it.
    const NAME: &'static str;
}

macro_rules! messages {
    ($($message:ty => $name:literal),+ $(,)?) => {$(
        impl sealed::Message for $message {}
        impl Message for $message {
            const NAME: &'static str = $name;
        }
    )+};
}
messages!(
    Request => "request",
    Carried => "carried request",
    Reply => "reply",
    Event => "event",
);

/// The status every reply of open-sesame's carries: a reply is its
/// payload, and a refusal is not a reply.
pub(crate) const REPLIED: u32 = 0;

/// A message that did not become bytes, or bytes that are no message.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("message encoding stopped")]
    EncodingStopped(#[source] Stopped),
    #[error("message decoding stopped")]
    DecodingStopped(#[source] Stopped),
    #[error("{what} not encoded")]
    Encode {
        what: &'static str,
        #[source]
        cause: exact::EncodeError,
    },
    #[error("{len} bytes are no {what}")]
    Decode {
        what: &'static str,
        len: usize,
        #[source]
        cause: exact::DecodeError,
    },
}

/// Attribution for incoming payloads only. Encoding a response or forwarding
/// an admitted frame cannot spend an inbound peer penalty.
pub(super) enum DecodeFailure {
    Invalid,
    Unavailable(WireError),
}

impl WireError {
    /// During an ask, only encoding precedes submission. A reply can fail to
    /// be read after the server has performed the effect.
    #[must_use]
    pub const fn is_encoding(&self) -> bool {
        match self {
            Self::Encode { .. } | Self::EncodingStopped(_) => true,
            Self::Decode { .. } | Self::DecodingStopped(_) => false,
        }
    }

    pub(super) fn attribute_decode(self) -> DecodeFailure {
        match self.codec_class() {
            exact::DecodeError::LocalResource => DecodeFailure::Unavailable(self),
            exact::DecodeError::Malformed
            | exact::DecodeError::Trailing
            | exact::DecodeError::Unsupported
            | exact::DecodeError::DepthLimit => DecodeFailure::Invalid,
        }
    }

    /// Shared refusal class without exposing the native storage cause.
    #[must_use]
    pub const fn codec_class(&self) -> exact::DecodeError {
        match self {
            Self::EncodingStopped(_) | Self::DecodingStopped(_) => {
                exact::DecodeError::LocalResource
            }
            Self::Decode { cause, .. } => *cause,
            Self::Encode { cause, .. } => cause.codec_class(),
        }
    }

    const fn decoding<M: Message>(payload: &[u8], cause: exact::DecodeError) -> Self {
        Self::Decode {
            what: M::NAME,
            len: payload.len(),
            cause,
        }
    }
}

/// The bytes of `message`, encoded by a task.
///
/// # Errors
///
/// `EncodingStopped` at `deadline`; `Encode` when the message does not encode
/// or exceeds the transport limit.
pub(super) async fn encode<M: Message>(
    owner: &Governance,
    deadline: Instant,
    message: &M,
) -> Result<Encoded, WireError> {
    exact::encode_classified_async(&owner.scope::<Frame<M>>(), message, sleep_until(deadline))
        .await
        .map_err(WireError::EncodingStopped)?
        .map_err(|cause| WireError::Encode {
            what: M::NAME,
            cause,
        })
}

/// The message `payload` is, constructed by a task and kept with its owner.
pub(super) async fn hold<M: Message>(
    owner: &Governance,
    deadline: Instant,
    payload: &[u8],
) -> Result<Held<M>, WireError> {
    owner
        .scope::<Frame<M>>()
        .hold_async(payload, sleep_until(deadline))
        .await
        .map_err(WireError::DecodingStopped)?
        .map_err(|cause| WireError::decoding::<M>(payload, cause))
}

/// `payload` checked as a message by a task and not constructed.
pub(super) async fn inspect_async<'frame, M: Message>(
    owner: &Governance,
    deadline: Instant,
    payload: &'frame [u8],
) -> Result<Inspected<'frame, M>, WireError> {
    owner
        .scope::<Frame<M>>()
        .inspect_async(payload, sleep_until(deadline))
        .await
        .map_err(WireError::DecodingStopped)?
        .map_err(|cause| WireError::decoding::<M>(payload, cause))
}

/// As [`inspect_async`], within a router's callback, which cannot wait.
pub(super) fn inspect<'frame, M: Message>(
    scope: &Scope<'_, Frame<M>>,
    payload: &'frame [u8],
) -> Result<Inspected<'frame, M>, WireError> {
    scope
        .inspect(payload)
        .map_err(|cause| WireError::decoding::<M>(payload, cause))
}

/// As [`hold`], within a router's callback, which cannot wait.
pub(super) fn hold_now<M: Message>(
    scope: &Scope<'_, Frame<M>>,
    payload: &[u8],
) -> Result<Held<M>, WireError> {
    scope
        .hold(payload)
        .map_err(|cause| WireError::decoding::<M>(payload, cause))
}

/// The frame that carries `request` to its server as `asker`'s, byte for byte
/// as it was asked.
pub(super) fn forward(
    scope: &Scope<'_, Frame<Carried>>,
    asker: &Asker,
    request: &Inspected<'_, Request>,
) -> Result<Encoded, WireError> {
    exact::encode_classified(scope, &Carried { asker, request }).map_err(|cause| {
        WireError::Encode {
            what: Carried::<Request>::NAME,
            cause,
        }
    })
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use sesame_types::v1::{Principal, RequestRoute, SecretsOperation};

    use super::*;

    /// `SecretSet` of `work`'s `key` to `private`.
    const WRITE: &[u8] = b"\x82\x00\x82\x01\xa3\x00\x64work\x01\x43key\x02\x47private";
    /// `Status`, asked of the hub.
    const STATUS: &[u8] = b"\x82\x01\x05";

    fn within() -> Instant {
        Instant::now() + std::time::Duration::from_secs(10)
    }

    #[test]
    fn every_direction_uses_the_complete_transport_grant() {
        let grant =
            usize::try_from(rekindle_transport_ipc::v4::wire::constants::MAX_MESSAGE_LEN).unwrap();
        assert_eq!(Frame::<Request>::BYTES, grant);
        assert_eq!(Frame::<Carried>::BYTES, grant);
        assert_eq!(Frame::<Reply>::BYTES, grant);
        assert_eq!(Frame::<Event>::BYTES, grant);
    }

    #[test]
    fn inbound_oversize_is_a_peer_failure() {
        let owner = Governance::start();
        let scope = owner.scope::<Frame<Request>>();
        assert!(inspect(&scope.within_transport(WRITE.len()), WRITE).is_ok());
        let error = inspect(&scope.within_transport(WRITE.len() - 1), WRITE).unwrap_err();
        assert_eq!(error.codec_class(), exact::DecodeError::Malformed);
        assert!(matches!(error.attribute_decode(), DecodeFailure::Invalid));
    }

    #[tokio::test]
    async fn expired_calls_preserve_delivery_attribution_and_drain() {
        let owner = Governance::start();
        let deadline = Instant::now() - std::time::Duration::from_secs(1);
        let error = encode(&owner, deadline, &Event::WmOverlayShown)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            WireError::EncodingStopped(Stopped::Deadline)
        ));
        assert!(error.is_encoding());
        let error = hold::<Reply>(&owner, deadline, b"\x12").await.unwrap_err();
        assert!(!error.is_encoding());
        assert!(matches!(
            error.attribute_decode(),
            DecodeFailure::Unavailable(WireError::DecodingStopped(Stopped::Deadline))
        ));
        assert_eq!(owner.active(), 0);
    }

    /// What the hub forwards is what its asker sent, in the one envelope the
    /// serving daemon decodes, guarded exactly when the request is.
    #[tokio::test]
    async fn a_forwarded_request_is_the_inspected_bytes_in_their_envelope() {
        let owner = Governance::start();
        let scope = owner.scope::<Frame<Carried>>();
        for (principal, stated, request, sensitive) in [
            (Principal::User, &b"\x01"[..], WRITE, true),
            (
                Principal::Daemon(sesame_types::v1::Daemon::Clipboard),
                b"\x82\x00\x04",
                STATUS,
                false,
            ),
        ] {
            let asker = Asker::new(principal, [7; 32]);
            let inspected = inspect(&owner.scope(), request).unwrap();
            let frame = forward(&scope, &asker, &inspected).unwrap();
            let expected = [
                b"\xa2\x00\xa2\x00",
                stated,
                b"\x01\x58\x20",
                &[7; 32],
                b"\x01",
                request,
            ]
            .concat();
            assert_eq!(frame.as_ref(), expected);
            assert_eq!(matches!(frame, Encoded::Guarded(_)), sensitive);

            let held = hold::<Carried>(&owner, within(), frame.as_ref())
                .await
                .unwrap();
            assert_eq!(held.asker, asker);
            assert_eq!(held.request.route(), inspected.view().route());
            assert!(!format!("{held:?} {frame:?}").contains("private"));
            let own = encode(&owner, within(), &*held).await.unwrap();
            assert_eq!(own.as_ref(), expected);

            for limit in [0, expected.len() - 1] {
                assert!(matches!(
                    forward(&scope.within_transport(limit), &asker, &inspected),
                    Err(WireError::Encode {
                        what: "carried request",
                        cause: exact::EncodeError::TooLarge
                    })
                ));
            }
        }
    }

    /// The route is read without the secret beside it being copied, and only
    /// a complete frame has one.
    #[test]
    fn a_route_is_read_from_a_complete_frame_alone() {
        let owner = Governance::start();
        let scope = owner.scope::<Frame<Request>>();
        assert_eq!(
            inspect(&scope, WRITE).unwrap().view().route(),
            RequestRoute::Secrets(SecretsOperation::SecretSet)
        );
        for (invalid, class) in [
            (&WRITE[..WRITE.len() - 1], exact::DecodeError::Malformed),
            (b"", exact::DecodeError::Malformed),
            (b"\x82\x01\x05\x00", exact::DecodeError::Trailing),
        ] {
            let error = inspect(&scope, invalid).unwrap_err();
            assert_eq!(error.codec_class(), class);
            assert!(!error.is_encoding());
            assert_eq!(
                error.to_string(),
                format!("{} bytes are no request", invalid.len())
            );
            assert!(error.source().unwrap().is::<exact::DecodeError>());
            assert!(!format!("{error:?} {error}").contains("private"));
        }
    }
}
