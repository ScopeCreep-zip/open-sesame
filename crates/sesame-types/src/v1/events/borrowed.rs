//! Complete bus views. Private fields borrow the input through authorization.

use super::{
    EventBody, PrivateMessage, PublicMessage, ReplyBody, RequestBody, SecretsBody, SnippetsBody,
};
use crate::v1::exact::driver::{Carries, Scope};
use crate::v1::{GuardedRecord, exact};

/// A request awaiting principal and destination checks.
pub type BorrowedRequest<'frame> = RequestBody<&'frame [u8], &'frame str>;
/// A reply awaiting acquisition of its private fields.
pub type BorrowedReply<'frame> = ReplyBody<&'frame [u8], &'frame str>;
/// An event awaiting publisher checks.
pub type BorrowedEvent<'frame> = EventBody<&'frame str>;

macro_rules! views {
    ($($view:ident),+ $(,)?) => {$(
        impl<'frame> $view<'frame> {
            /// Inspect one complete frame before acquiring private fields.
            ///
            /// # Errors
            /// Refuses invalid, incomplete or suffixed payloads and local exhaustion.
            pub fn inspect(frame: &'frame [u8]) -> Result<Self, exact::DecodeError> {
                exact::decode(frame)
            }
        }
    )+};
}

views!(BorrowedReply, BorrowedEvent);

/// The inspected operation and its original positional encoding cannot be
/// replaced independently. Forwarding borrows the very bytes inspected.
///
/// ```compile_fail,E0451
/// use sesame_types::v1::RequestFrame;
/// let frame = RequestFrame::inspect(b"\x05\x01").unwrap();
/// let _ = RequestFrame { bytes: b"other", ..frame };
/// ```
pub struct RequestFrame<'frame> {
    request: BorrowedRequest<'frame>,
    bytes: &'frame [u8],
}

impl<'frame> RequestFrame<'frame> {
    /// # Errors
    /// Refuses incomplete, invalid or suffixed requests and local exhaustion.
    pub fn inspect(bytes: &'frame [u8]) -> Result<Self, exact::DecodeError> {
        Ok(Self {
            request: exact::decode(bytes)?,
            bytes,
        })
    }

    #[must_use]
    pub const fn request(&self) -> &BorrowedRequest<'frame> {
        &self.request
    }

    pub(super) const fn is_sensitive(&self) -> bool {
        self.request.is_sensitive()
    }
}

impl PublicMessage<'_, RequestFrame<'_>> {
    /// # Errors
    /// Refuses encoding or reservation failure and excess envelope length.
    pub fn prepend<P: exact::Payload<Storage = Vec<u8>> + exact::Encode>(
        self,
        scope: &Scope<'_, impl Carries<P>>,
        prefix: &P,
    ) -> Result<Vec<u8>, exact::EncodeError> {
        exact::encode_bounded_with_suffix(scope, prefix, self.0.bytes)
    }
}

impl PrivateMessage<'_, RequestFrame<'_>> {
    /// # Errors
    /// Refuses encoding or reservation failure and excess envelope length.
    pub fn prepend<'a, P: exact::Payload<Storage = Vec<u8>> + exact::Encode>(
        self,
        scope: &Scope<'_, impl Carries<PrivateMessage<'a, P>>>,
        prefix: &'a P,
    ) -> Result<GuardedRecord, exact::EncodeError> {
        // The public prefix is emitted directly into the guarded envelope.
        exact::encode_guarded_with_suffix(scope, &PrivateMessage(prefix), self.0.bytes)
    }
}

macro_rules! redacted {
    ($($body:ty),+ $(,)?) => {$(
        impl std::fmt::Debug for $body {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(self.name()).finish_non_exhaustive()
            }
        }
    )+};
}

redacted!(
    BorrowedRequest<'_>,
    BorrowedReply<'_>,
    BorrowedEvent<'_>,
    SecretsBody<&[u8]>,
    SnippetsBody<&str>,
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::MessageStorage;

    #[test]
    fn private_fields_stay_in_the_complete_frame_and_out_of_debug() {
        let request = b"\x00\x01\x01p\x01k\x07private";
        let reply = b"\x00\x01k\x07private\x00";
        let event = b"\x13\x01m\x07private";
        let frame = RequestFrame::inspect(request).unwrap();
        let asked = frame.request();
        let answered = BorrowedReply::inspect(reply).unwrap();
        let published = BorrowedEvent::inspect(event).unwrap();
        let BorrowedRequest::Secrets(body @ SecretsBody::SecretSet { value, .. }) = asked else {
            panic!("expected secret write")
        };
        let BorrowedReply::SecretGet { value: found, .. } = &answered else {
            panic!("expected secret answer")
        };
        let BorrowedEvent::MacroTriggered {
            expansion_preview, ..
        } = &published
        else {
            panic!("expected macro preview")
        };
        assert_eq!(value.as_ptr(), request[7..].as_ptr());
        assert_eq!(found.as_ptr(), reply[4..].as_ptr());
        assert_eq!(expansion_preview.as_ptr(), event[4..].as_ptr());
        let debug = format!("{asked:?} {body:?} {answered:?} {published:?}");
        assert!(!debug.contains("private"));
        assert!(!debug.contains("112"));
        assert!(debug.contains("SecretSet"));
        assert!(RequestFrame::inspect(reply).is_err());
        assert!(BorrowedReply::inspect(event).is_err());
        assert!(BorrowedEvent::inspect(request).is_err());
    }

    #[test]
    #[cfg(feature = "test-seams")]
    fn refused_preview_list_wipes_the_prefix_and_can_retry_the_same_borrow() {
        use crate::v1::{GuardedText, Reply};
        use std::collections::TryReserveError;
        use std::sync::mpsc::TryRecvError;

        let input = b"\x1f\x02\x01a\x07private\x01b\x06second";
        let wire = BorrowedReply::inspect(input).unwrap();
        let mut release = None;
        let refused = wire.protect::<TryReserveError>(
            |_| panic!("unexpected binary field"),
            |preview| {
                if release.is_some() {
                    assert_eq!(preview, "second");
                    return Err(String::new().try_reserve_exact(usize::MAX).unwrap_err());
                }
                assert_eq!(preview.as_ptr(), input[5..].as_ptr());
                let mut record = GuardedRecord::try_from(preview.as_bytes())?;
                release = Some(record.observe_release());
                Ok(GuardedText::try_from(record).unwrap())
            },
        );
        assert!(refused.is_err());
        let release = release.unwrap();
        assert_eq!(release.try_recv(), Ok((7, true)));
        assert_eq!(release.try_recv(), Err(TryRecvError::Disconnected));

        let reply = wire
            .protect::<TryReserveError>(
                |_| panic!("unexpected binary field"),
                GuardedText::try_from,
            )
            .unwrap();
        let BorrowedReply::SnippetList { snippets } = &wire else {
            panic!("expected list")
        };
        let Reply::SnippetList { snippets: retained } = &reply else {
            panic!("expected retained list")
        };
        assert_ne!(retained[0].trigger.as_ptr(), snippets[0].trigger.as_ptr());
        drop(wire);
        let diagnostic = format!("{reply:?}");
        assert!(!diagnostic.contains("private"));
        assert!(!diagnostic.contains("second"));
        assert_eq!(retained[0].template_preview, "private");
        assert_eq!(retained[1].template_preview, "second");
    }

    #[test]
    fn refused_event_acquisition_leaves_the_same_preview_available() {
        let bytes = b"\x13\x01m\x07private";
        let wire = BorrowedEvent::inspect(bytes).unwrap();
        let BorrowedEvent::MacroTriggered { macro_id, .. } = &wire else {
            panic!("expected macro")
        };
        let refused = wire.protect(|text| {
            assert_eq!(text.as_ptr(), bytes[4..].as_ptr());
            Err(String::new().try_reserve_exact(usize::MAX).unwrap_err())
        });
        assert!(refused.is_err());
        let owned = crate::v1::Event::try_from(&wire).unwrap();
        assert!(!format!("{owned:?}").contains("private"));
        let crate::v1::Event::MacroTriggered {
            macro_id: name,
            expansion_preview,
        } = owned
        else {
            panic!("expected macro")
        };
        assert_ne!(name.as_ptr(), macro_id.as_ptr());
        drop(wire);
        assert_eq!(name, "m");
        assert_eq!(expansion_preview, "private");
    }

    #[test]
    fn delegated_scope_survives_the_original_event() {
        use crate::v1::{AgentId, Capability, CapabilitySet, Event};
        let scope = CapabilitySet::try_from([Capability::Delegate {
            max_depth: 1,
            scope: CapabilitySet::all().unwrap(),
        }])
        .unwrap();
        let wire = BorrowedEvent::AuthorizationGrant {
            request_id: uuid::Uuid::from_u128(1),
            delegator: AgentId::from_uuid(uuid::Uuid::from_u128(2)),
            scope,
            ttl_seconds: 60,
            point_of_use_filter: None,
        };
        let Event::AuthorizationGrant { scope, .. } = Event::try_from(&wire).unwrap() else {
            panic!("expected grant")
        };
        drop(wire);
        let [Capability::Delegate { max_depth, scope }] = scope.members() else {
            panic!("expected one delegate")
        };
        assert_eq!(*max_depth, 1);
        assert_eq!(scope, &CapabilitySet::all().unwrap());
    }

    #[test]
    fn only_the_inspected_request_can_supply_the_final_field() {
        struct Forward;
        impl exact::driver::Contract for Forward {
            const BYTES: usize = 32;
        }
        impl Carries<&str> for Forward {}
        impl Carries<PrivateMessage<'_, &str>> for Forward {}
        let owner = exact::driver::Governance::start();
        let private = b"\x00\x01\x01p\x01k\x07private";
        let public = b"\x05\x01";
        for (bytes, guarded) in [(private.as_slice(), true), (public.as_slice(), false)] {
            let frame = RequestFrame::inspect(bytes).unwrap();
            let limit = 2 + bytes.len();
            for bound in [limit - 1, limit] {
                let scope = owner.scope::<Forward>().within_transport(bound);
                match frame.storage() {
                    MessageStorage::Public(body) => {
                        assert!(!guarded);
                        let result = body.prepend(&scope, &"a");
                        if bound == limit {
                            assert_eq!(result.unwrap(), b"\x01a\x05\x01");
                        } else {
                            assert!(matches!(result, Err(exact::EncodeError::TooLarge)));
                        }
                    }
                    MessageStorage::Guarded(body) => {
                        assert!(guarded);
                        let result = body.prepend(&scope, &"a");
                        if bound == limit {
                            let record = result.unwrap();
                            assert_eq!(record.as_ref().split_at(2), (b"\x01a".as_slice(), bytes));
                        } else {
                            assert!(matches!(result, Err(exact::EncodeError::TooLarge)));
                        }
                    }
                }
            }
        }
    }
}
