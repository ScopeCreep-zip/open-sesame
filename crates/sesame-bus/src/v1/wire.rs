//! A bus message as the bytes a session carries.
//!
//! The session carries a payload it gives no meaning. Each of open-sesame's
//! four message types (`Request`, `Carried`, `Reply`, `Event`) is carried by its own
//! call of the transport, so a payload's type is known from how it came
//! and nothing in the bytes says which it is: a request's bytes are decoded
//! as a request and as nothing else.

use sesame_types::v1::{
    BorrowedEvent, BorrowedReply, BorrowedRequest, Event, GuardedRecord, GuardedText,
    MessageStorage, ProtectedAllocError, Reply, Request, RequestFrame, SensitiveBytes, exact,
};

use super::carried::{Asker, Carried};
use sesame_types::v1::exact::driver::{
    Carries, Contract, Governance, Scope, Stopped, TransportCeiling,
};
use sesame_types::v1::{PrivateMessage, PublicMessage};
use tokio::time::{Instant, sleep_until};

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

impl Carries<Carried<()>> for Frame<Carried> {}
impl Carries<PrivateMessage<'_, Carried<()>>> for Frame<Carried> {}
impl Carries<Carried<PublicMessage<'_, Request>, &Asker>> for Frame<Carried> {}
impl Carries<Carried<PrivateMessage<'_, Request>, &Asker>> for Frame<Carried> {}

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
    #[error("protected storage unavailable")]
    Storage(#[from] ProtectedAllocError),
    #[error("guarded text storage unavailable")]
    Text(#[from] std::collections::TryReserveError),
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
    /// During an ask, only encoding precedes submission. Reply inspection
    /// and acquisition can fail after the server has performed the effect.
    #[must_use]
    pub const fn is_encoding(&self) -> bool {
        match self {
            Self::Encode { .. } | Self::EncodingStopped(_) => true,
            Self::Decode { .. } | Self::Storage(_) | Self::Text(_) | Self::DecodingStopped(_) => {
                false
            }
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
            Self::Storage(_)
            | Self::Text(_)
            | Self::EncodingStopped(_)
            | Self::DecodingStopped(_) => exact::DecodeError::LocalResource,
            Self::Decode { cause, .. } => *cause,
            Self::Encode { cause, .. } => cause.codec_class(),
        }
    }
}

mod sealed {
    pub trait Message: Sized {
        fn encode_body(
            &self,
            scope: &super::Scope<'_, super::Frame<Self>>,
        ) -> Result<super::Payload, super::exact::EncodeError>;
    }
}

/// The four transport payloads. Only their schema can select ordinary storage.
pub trait Message: sealed::Message {}

macro_rules! messages {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl Message for $ty {}
            impl Carries<PublicMessage<'_, $ty>> for Frame<$ty> {}
            impl Carries<PrivateMessage<'_, $ty>> for Frame<$ty> {}
            impl sealed::Message for $ty {
                fn encode_body(&self, scope: &Scope<'_, Frame<Self>>) -> Result<Payload, exact::EncodeError> {
                    match self.storage() {
                        MessageStorage::Public(body) => public(scope, &body),
                        MessageStorage::Guarded(body) => guarded(scope, &body),
                    }
                }
            }
        )+
    };
}

messages!(Request, Reply, Event);

impl Message for Carried {}
impl sealed::Message for Carried {
    fn encode_body(&self, scope: &Scope<'_, Frame<Self>>) -> Result<Payload, exact::EncodeError> {
        let asker = &self.asker;
        match self.request.storage() {
            MessageStorage::Public(request) => public(scope, &Carried { asker, request }),
            MessageStorage::Guarded(request) => guarded(scope, &Carried { asker, request }),
        }
    }
}

fn public<T: exact::Payload<Storage = Vec<u8>> + exact::Encode>(
    scope: &Scope<'_, impl Carries<T>>,
    body: &T,
) -> Result<Payload, exact::EncodeError> {
    exact::encode_bounded(scope, body).map(Payload::Plain)
}

fn guarded<T: exact::Payload<Storage = GuardedRecord> + exact::Encode>(
    scope: &Scope<'_, impl Carries<T>>,
    body: &T,
) -> Result<Payload, exact::EncodeError> {
    exact::encode_guarded_bounded(scope, body).map(Payload::Guarded)
}

/// Encoded storage stays owned until the transport finishes borrowing it.
#[derive(Debug)]
pub enum Payload {
    Plain(Vec<u8>),
    Guarded(GuardedRecord),
}

impl AsRef<[u8]> for Payload {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Plain(bytes) => bytes,
            Self::Guarded(record) => record.as_ref(),
        }
    }
}

/// The bytes of `message`, a `what` (named for the error's reader).
///
/// ```compile_fail,E0308
/// use sesame_bus::v1::wire::{Frame, encode};
/// use sesame_types::v1::{Reply, Request, exact::driver::Scope};
/// fn wrong(scope: &Scope<'_, Frame<Request>>, reply: &Reply) {
///     let _ = encode(scope, "reply", reply);
/// }
/// ```
///
/// # Errors
///
/// `Encode` when the message does not serialize or exceeds the transport limit.
pub fn encode<M: Message>(
    scope: &Scope<'_, Frame<M>>,
    what: &'static str,
    message: &M,
) -> Result<Payload, WireError> {
    message
        .encode_body(scope)
        .map_err(|cause| WireError::Encode { what, cause })
}

pub(super) async fn outgoing<M: Message>(
    owner: &Governance,
    deadline: Instant,
    what: &'static str,
    message: &M,
) -> Result<Payload, WireError> {
    owner
        .scope::<Frame<M>>()
        .run(sleep_until(deadline), |scope| encode(scope, what, message))
        .await
        .map_err(WireError::EncodingStopped)?
}

type Reader<'frame, M, T> = fn(&Scope<'_, Frame<M>>, &'frame [u8]) -> Result<T, WireError>;

pub(super) async fn incoming<'a, M: Message, T>(
    owner: &Governance,
    deadline: Instant,
    payload: &'a [u8],
    read: Reader<'a, M, T>,
) -> Result<T, WireError> {
    owner
        .scope::<Frame<M>>()
        .run(sleep_until(deadline), |scope| read(scope, payload))
        .await
        .map_err(WireError::DecodingStopped)?
}

fn decoded<M>(
    what: &'static str,
    payload: &[u8],
    result: Result<M, exact::DecodeError>,
) -> Result<M, WireError> {
    result.map_err(|cause| WireError::Decode {
        what,
        len: payload.len(),
        cause,
    })
}

fn admitted<'a, M: Message>(
    scope: &Scope<'_, Frame<M>>,
    payload: &'a [u8],
) -> Result<&'a [u8], exact::DecodeError> {
    scope.admit(payload).ok_or(exact::DecodeError::Malformed)
}

pub(super) fn request<'a>(
    scope: &Scope<'_, Frame<Request>>,
    payload: &'a [u8],
) -> Result<RequestFrame<'a>, WireError> {
    decoded(
        "request",
        payload,
        admitted(scope, payload).and_then(RequestFrame::inspect),
    )
}

pub(super) fn carried<'a>(
    scope: &Scope<'_, Frame<Carried>>,
    payload: &'a [u8],
) -> Result<Carried<BorrowedRequest<'a>, Asker<&'a str>>, WireError> {
    decoded(
        "carried request",
        payload,
        admitted(scope, payload).and_then(exact::decode),
    )
}

pub(super) fn publication<'a>(
    scope: &Scope<'_, Frame<Event>>,
    payload: &'a [u8],
) -> Result<BorrowedEvent<'a>, WireError> {
    decoded(
        "event",
        payload,
        admitted(scope, payload).and_then(BorrowedEvent::inspect),
    )
}

pub(super) fn reply(scope: &Scope<'_, Frame<Reply>>, payload: &[u8]) -> Result<Reply, WireError> {
    reply_with(
        scope,
        payload,
        SensitiveBytes::try_from_slice,
        GuardedText::try_from,
    )
}

fn reply_with<'frame>(
    scope: &Scope<'_, Frame<Reply>>,
    payload: &'frame [u8],
    protect: impl FnOnce(&'frame [u8]) -> Result<SensitiveBytes, ProtectedAllocError>,
    mut text: impl FnMut(&'frame str) -> Result<GuardedText, std::collections::TryReserveError>,
) -> Result<Reply, WireError> {
    decoded(
        "reply",
        payload,
        admitted(scope, payload).and_then(BorrowedReply::inspect),
    )?
    .protect(
        |value| protect(value).map_err(WireError::Storage),
        |value| text(value).map_err(WireError::Text),
    )
}

pub(super) fn event(scope: &Scope<'_, Frame<Event>>, payload: &[u8]) -> Result<Event, WireError> {
    event_with(scope, payload, GuardedText::try_from)
}

fn event_with<'frame>(
    scope: &Scope<'_, Frame<Event>>,
    payload: &'frame [u8],
    text: impl FnOnce(&'frame str) -> Result<GuardedText, std::collections::TryReserveError>,
) -> Result<Event, WireError> {
    publication(scope, payload)?
        .protect(text)
        .map_err(WireError::Text)
}

#[cfg(test)]
mod tests {
    use sesame_types::v1::{
        AuthFactorId, HubRequest, SecretsRequest, SnippetsRequest, TrustProfileName,
    };

    use super::*;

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
    fn inbound_oversize_is_a_peer_failure_before_acquisition() {
        let owner = Governance::start();
        let scope = owner.scope::<Frame<Reply>>();
        let bytes = b"\x01\x01\x00";
        assert!(reply(&scope.within_transport(bytes.len()), bytes).is_ok());
        let error = reply_with(
            &scope.within_transport(bytes.len() - 1),
            bytes,
            |_| panic!("oversized secret acquired"),
            |_| panic!("oversized text acquired"),
        )
        .unwrap_err();
        assert_eq!(error.codec_class(), exact::DecodeError::Malformed);
        assert!(matches!(error.attribute_decode(), DecodeFailure::Invalid));
    }

    #[tokio::test]
    async fn expired_calls_preserve_delivery_attribution_and_drain() {
        let owner = Governance::start();
        let deadline = Instant::now() - std::time::Duration::from_secs(1);
        let error = outgoing(&owner, deadline, "event", &Event::WmOverlayShown)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            WireError::EncodingStopped(Stopped::Deadline)
        ));
        assert!(error.is_encoding());
        let error = incoming(&owner, deadline, b"", reply).await.unwrap_err();
        assert!(!error.is_encoding());
        assert!(matches!(
            error.attribute_decode(),
            DecodeFailure::Unavailable(WireError::DecodingStopped(Stopped::Deadline))
        ));
        assert_eq!(owner.active(), 0);
    }

    fn work() -> TrustProfileName {
        TrustProfileName::try_from("work").expect("a profile name")
    }

    #[test]
    fn only_a_complete_secret_reply_acquires_protected_storage() {
        use std::error::Error;

        let bytes = b"\x00\x01k\x07private\x00";
        for invalid in [&bytes[..11], b"\x00\x01k\x07private\x00\x00"] {
            assert!(matches!(
                reply_with(
                    &Governance::start().scope(),
                    invalid,
                    |_| panic!("allocated before exhaustion"),
                    GuardedText::try_from
                ),
                Err(WireError::Decode { .. })
            ));
        }
        let error = reply_with(
            &Governance::start().scope(),
            bytes,
            |value| {
                assert_eq!(value.as_ptr(), bytes[4..].as_ptr());
                Err(ProtectedAllocError::Unsupported)
            },
            GuardedText::try_from,
        )
        .unwrap_err();
        assert!(matches!(error, WireError::Storage(_)));
        assert!(!error.is_encoding());
        assert_eq!(error.codec_class(), exact::DecodeError::LocalResource);
        assert!(error.source().unwrap().is::<ProtectedAllocError>());
        assert!(!format!("{error} {error:?}").contains("private"));
        let Reply::SecretGet { value, .. } = reply(&Governance::start().scope(), bytes).unwrap()
        else {
            panic!("wrong reply");
        };
        assert_eq!(value, SensitiveBytes::try_from_slice(b"private").unwrap());
        assert!(matches!(
            reply_with(
                &Governance::start().scope(),
                b"\x01\x01\x00",
                |_| panic!("public acknowledgement"),
                |_| panic!("public acknowledgement")
            ),
            Ok(Reply::SecretSet {
                success: true,
                denial: None
            })
        ));
    }

    #[test]
    fn private_text_is_acquired_only_after_exhaustion() {
        use std::error::Error;
        let clipboard = b"\x1c\x01\x07private\x00";
        for invalid in [
            b"\x1c\x01\x07private\x00\x00".as_slice(),
            &clipboard[..10],
            b"\x1c\x01\x01\xff\x00",
            b"\x1f\x01\x01t\x07private\x00",
            b"\x20\x01\x07private\x00",
        ] {
            assert!(matches!(
                reply_with(
                    &Governance::start().scope(),
                    invalid,
                    SensitiveBytes::try_from_slice,
                    |_| panic!("copied before exhaustion")
                ),
                Err(WireError::Decode { .. })
            ));
        }
        let refused = reply_with(
            &Governance::start().scope(),
            clipboard,
            SensitiveBytes::try_from_slice,
            |text| {
                assert_eq!(text.as_ptr(), clipboard[3..].as_ptr());
                Err(String::new().try_reserve_exact(usize::MAX).unwrap_err())
            },
        )
        .unwrap_err();
        assert!(matches!(refused, WireError::Text(_)));
        assert!(!refused.is_encoding());
        assert_eq!(refused.codec_class(), exact::DecodeError::LocalResource);
        assert!(
            refused
                .source()
                .unwrap()
                .is::<std::collections::TryReserveError>()
        );
        assert!(!format!("{refused:?} {refused}").contains("private"));
        assert!(
            matches!(reply(&Governance::start().scope(), clipboard), Ok(Reply::ClipboardGet { content: Some(value), content_type: None }) if value == "private")
        );
        assert!(
            matches!(reply(&Governance::start().scope(), b"\x20\x01\x07private"), Ok(Reply::SnippetExpand { expanded: Some(value) }) if value == "private")
        );
        assert!(
            matches!(reply(&Governance::start().scope(), b"\x1f\x01\x01t\x07private"), Ok(Reply::SnippetList { snippets }) if snippets[0].template_preview == "private")
        );
        assert!(
            matches!(event(&Governance::start().scope(), b"\x13\x01m\x07private"), Ok(Event::MacroTriggered { expansion_preview, .. }) if expansion_preview == "private")
        );
        assert!(matches!(
            event_with(
                &Governance::start().scope(),
                b"\x13\x01m\x07private\x00",
                |_| panic!("copied a suffixed event")
            ),
            Err(WireError::Decode { .. })
        ));
        let frame = b"\x13\x01m\x07private";
        let error = event_with(&Governance::start().scope(), frame, |value| {
            assert_eq!(value.as_ptr(), frame[4..].as_ptr());
            Err(String::new().try_reserve_exact(usize::MAX).unwrap_err())
        })
        .unwrap_err();
        assert!(matches!(error, WireError::Text(_)));
        assert!(!format!("{error:?} {error}").contains("private"));
    }

    #[test]
    fn history_borrows_through_the_last_timestamp_and_rejects_partial_lists() {
        let history = b"\x1a\x01\x100123456789abcdef\x01t\x01\x10fedcba9876543210\x07private\x2a";
        for invalid in [
            &history[..history.len() - 1],
            b"\x1a\x01\x100123456789abcdef\x01t\x01\x10fedcba9876543210\x07private\x2a\x00",
        ] {
            assert!(matches!(
                reply_with(
                    &Governance::start().scope(),
                    invalid,
                    SensitiveBytes::try_from_slice,
                    |_| panic!("copied before admission")
                ),
                Err(WireError::Decode { .. })
            ));
        }
        let Reply::ClipboardHistory { entries } = reply_with(
            &Governance::start().scope(),
            history,
            SensitiveBytes::try_from_slice,
            |preview| {
                assert_eq!(preview.as_ptr(), history[40..].as_ptr());
                GuardedText::try_from(preview)
            },
        )
        .unwrap() else {
            panic!("wrong history reply");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].timestamp_ms, 42);
        assert_eq!(
            entries[0].preview,
            GuardedText::try_from("private").unwrap()
        );
        assert!(!format!("{entries:?}").contains("private"));

        let snippets = b"\x1f\x03\x01a\x07private\x01b\x06second\x01c\x05third";
        let mut calls = 0;
        let error = reply_with(
            &Governance::start().scope(),
            snippets,
            SensitiveBytes::try_from_slice,
            |preview| {
                calls += 1;
                match calls {
                    1 => GuardedText::try_from(preview),
                    2 => {
                        assert_eq!(preview.as_ptr(), snippets[15..].as_ptr());
                        Err(String::new().try_reserve_exact(usize::MAX).unwrap_err())
                    }
                    _ => panic!("continued after local refusal"),
                }
            },
        )
        .unwrap_err();
        assert_eq!(calls, 2);
        assert!(matches!(error, WireError::Text(_)));
        assert!(!format!("{error:?} {error}").contains("second"));
    }

    #[test]
    fn message_limit_includes_discriminants_and_lengths_in_both_storage_classes() {
        for (reply, length) in [
            (Reply::SnippetAdd { success: true }, 2),
            (
                Reply::SnippetExpand {
                    expanded: Some("é".try_into().unwrap()),
                },
                5,
            ),
        ] {
            let owner = Governance::start();
            let scope = owner.scope::<Frame<Reply>>();
            let frame = encode(&scope.within_transport(length), "reply", &reply).unwrap();
            assert_eq!(frame.as_ref().len(), length);
            assert!(matches!(
                encode(&scope.within_transport(length - 1), "reply", &reply),
                Err(WireError::Encode {
                    what: "reply",
                    cause: exact::EncodeError::TooLarge
                })
            ));
        }
    }

    #[test]
    fn custody_follows_the_variant_through_forwarding() {
        for request in [
            SecretsRequest::SecretSet {
                profile: work(),
                key: "key".into(),
                value: SensitiveBytes::empty(),
            },
            SecretsRequest::FactorSubmit {
                profile: work(),
                factor_id: AuthFactorId::Password,
                key_material: SensitiveBytes::empty(),
                audit_metadata: sesame_types::v1::FactorMetadata::default(),
            },
        ] {
            let request = Request::from(request);
            assert!(matches!(
                encode(&Governance::start().scope(), "request", &request),
                Ok(Payload::Guarded(_))
            ));
            let carried = Carried {
                asker: crate::v1::carried::Asker::hub([0; 32]),
                request,
            };
            let Payload::Guarded(bytes) =
                encode(&Governance::start().scope(), "carried request", &carried).unwrap()
            else {
                panic!("forwarding lost the guard");
            };
            let decoded = super::carried(&Governance::start().scope(), bytes.as_ref()).unwrap();
            assert_eq!(decoded.asker.name, carried.asker.name);
            assert_eq!(decoded.asker.peer, carried.asker.peer);
            assert!(
                bytes
                    .as_ref()
                    .as_ptr_range()
                    .contains(&decoded.asker.name.as_ptr())
            );
            assert_eq!(decoded.request.name(), carried.request.name());
        }
        for reply in [
            Reply::SecretGet {
                key: "key".into(),
                value: SensitiveBytes::empty(),
                denial: None,
            },
            Reply::ClipboardGet {
                content: Some("private".try_into().unwrap()),
                content_type: None,
            },
            Reply::ClipboardHistory {
                entries: Vec::new(),
            },
            Reply::SnippetList {
                snippets: Vec::new(),
            },
            Reply::SnippetExpand {
                expanded: Some("private".try_into().unwrap()),
            },
        ] {
            assert!(matches!(
                encode(&Governance::start().scope(), "reply", &reply),
                Ok(Payload::Guarded(_))
            ));
            assert!(!format!("{reply:?}").contains("private"));
        }
        let request = Request::from(HubRequest::Status);
        assert!(matches!(
            encode(&Governance::start().scope(), "request", &request),
            Ok(Payload::Plain(_))
        ));
        let windows = Reply::WmListWindows {
            windows: Vec::new(),
        };
        assert!(matches!(
            encode(&Governance::start().scope(), "reply", &windows),
            Ok(Payload::Plain(_))
        ));
    }

    #[test]
    fn templates_and_previews_are_guarded_and_redacted() {
        let request = Request::from(SnippetsRequest::SnippetAdd {
            profile: work(),
            trigger: "shortcut".into(),
            template: "private template".try_into().unwrap(),
        });
        assert!(matches!(
            encode(&Governance::start().scope(), "request", &request),
            Ok(Payload::Guarded(_))
        ));
        assert!(!format!("{request:?}").contains("private"));
        let carried = Carried {
            asker: crate::v1::carried::Asker::hub([0; 32]),
            request,
        };
        assert!(matches!(
            encode(&Governance::start().scope(), "carried request", &carried),
            Ok(Payload::Guarded(_))
        ));
        let event = Event::MacroTriggered {
            macro_id: "shortcut".into(),
            expansion_preview: "private preview".try_into().unwrap(),
        };
        assert!(matches!(
            encode(&Governance::start().scope(), "event", &event),
            Ok(Payload::Guarded(_))
        ));
        assert!(!format!("{event:?}").contains("private"));
    }

    #[test]
    fn encoding_retains_the_local_cause_without_custom_text() {
        use std::error::Error;

        struct Refused;
        impl exact::Payload for Refused {
            type Storage = Vec<u8>;
        }
        impl Message for Refused {}
        impl Carries<Refused> for Frame<Refused> {}
        impl sealed::Message for Refused {
            fn encode_body(
                &self,
                scope: &Scope<'_, Frame<Self>>,
            ) -> Result<Payload, exact::EncodeError> {
                public(scope, self)
            }
        }
        impl serde::Serialize for Refused {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("private message content"))
            }
        }

        let error = encode(&Governance::start().scope(), "reply", &Refused).unwrap_err();
        assert!(error.is_encoding());
        assert_eq!(error.codec_class(), exact::DecodeError::Malformed);
        assert!(matches!(
            &error,
            WireError::Encode {
                what: "reply",
                cause: exact::EncodeError::Codec(_)
            }
        ));
        let cause = error.source().unwrap();
        assert!(cause.is::<exact::EncodeError>());
        let codec = cause.source().unwrap();
        assert!(codec.is::<sesame_types::v1::PrivateCause>());
        assert!(codec.source().is_none());
        assert_eq!(
            sesame_types::v1::Diagnostic(&error).to_string(),
            "reply not encoded: invalid encoded value"
        );
        assert_eq!(error.to_string(), "reply not encoded");
        assert!(!error.to_string().contains(&codec.to_string()));
        assert!(!format!("{error:?} {error} {codec}").contains("private message content"));
        for (bytes, expected) in [
            (
                b"\x02private message content".as_slice(),
                exact::DecodeError::Malformed,
            ),
            (b"\x01private message content", exact::DecodeError::Trailing),
        ] {
            let error = decoded("reply", bytes, exact::decode::<bool>(bytes)).unwrap_err();
            assert!(!error.is_encoding());
            assert_eq!(error.codec_class(), expected);
            let cause = error.source().unwrap();
            assert!(cause.is::<exact::DecodeError>());
            assert_eq!(
                error.to_string(),
                format!("{} bytes are no reply", bytes.len())
            );
            assert!(!error.to_string().contains(&cause.to_string()));
            assert!(!format!("{error:?} {error}").contains("private message content"));
        }
    }

    #[test]
    fn a_message_decodes_as_what_was_encoded() {
        let asked = encode(
            &Governance::start().scope(),
            "request",
            &Request::from(SecretsRequest::SecretList { profile: work() }),
        )
        .expect("encoded");
        let frame = request(&Governance::start().scope(), asked.as_ref()).expect("decoded");
        let BorrowedRequest::Secrets(sesame_types::v1::SecretsBody::SecretList { profile }) =
            frame.request()
        else {
            panic!("another request");
        };
        assert_eq!(profile, &work());

        let answered = encode(
            &Governance::start().scope(),
            "reply",
            &Reply::SnippetAdd { success: true },
        )
        .expect("encoded");
        assert!(matches!(
            reply(&Governance::start().scope(), answered.as_ref()),
            Ok(Reply::SnippetAdd { success: true })
        ));

        let published = encode(
            &Governance::start().scope(),
            "event",
            &Event::WmOverlayShown,
        )
        .expect("encoded");
        assert!(matches!(
            event(&Governance::start().scope(), published.as_ref()),
            Ok(Event::WmOverlayShown)
        ));
    }

    #[test]
    fn bytes_after_a_message_are_refused() {
        let Payload::Plain(mut suffixed) = encode(
            &Governance::start().scope(),
            "event",
            &Event::WmOverlayShown,
        )
        .unwrap() else {
            panic!("public event allocated guarded storage");
        };
        suffixed.push(0);
        assert!(matches!(
            event(&Governance::start().scope(), &suffixed),
            Err(WireError::Decode {
                what: "event",
                len: 2,
                ..
            })
        ));
    }

    #[test]
    fn bytes_cut_short_and_no_bytes_are_refused() {
        let asked = encode(
            &Governance::start().scope(),
            "request",
            &Request::from(SecretsRequest::SecretList { profile: work() }),
        )
        .expect("encoded");
        let bytes = asked.as_ref();
        assert!(request(&Governance::start().scope(), &bytes[..bytes.len() - 1]).is_err());
        assert!(request(&Governance::start().scope(), &[]).is_err());
    }
}
