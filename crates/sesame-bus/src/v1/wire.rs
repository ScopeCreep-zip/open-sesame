//! A bus message as the bytes a session carries.
//!
//! The session carries a payload it gives no meaning. Each of open-sesame's
//! three message types (`Request`, `Reply`, `Event`) is carried by its own
//! call of the transport, so a payload's type is known from how it came
//! and nothing in the bytes says which it is: a request's bytes are decoded
//! as a request and as nothing else.

use serde::Serialize;
use serde::de::DeserializeOwned;

/// The status every reply of open-sesame's carries: a reply is its
/// payload, and a refusal is not a reply.
pub(crate) const REPLIED: u32 = 0;

/// A message that did not become bytes, or bytes that are no message.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("{what} not encoded: {cause}")]
    Encode {
        what: &'static str,
        cause: postcard::Error,
    },
    #[error("{len} bytes are no {what}: {cause}")]
    Decode {
        what: &'static str,
        len: usize,
        cause: postcard::Error,
    },
}

/// The bytes of `message`, a `what` (named for the error's reader).
///
/// # Errors
///
/// `Encode` when the message does not serialize.
pub fn encode<M: Serialize>(what: &'static str, message: &M) -> Result<Vec<u8>, WireError> {
    postcard::to_stdvec(message).map_err(|cause| WireError::Encode { what, cause })
}

/// The `what` that `payload` is, all of it: bytes after the message are
/// not a message.
///
/// # Errors
///
/// `Decode` for bytes that are not exactly one `M`.
pub fn decode<M: DeserializeOwned>(what: &'static str, payload: &[u8]) -> Result<M, WireError> {
    let refused = |cause| WireError::Decode {
        what,
        len: payload.len(),
        cause,
    };
    let (message, rest) = postcard::take_from_bytes::<M>(payload).map_err(refused)?;
    if rest.is_empty() {
        Ok(message)
    } else {
        Err(refused(postcard::Error::SerdeDeCustom))
    }
}

#[cfg(test)]
mod tests {
    use sesame_types::v1::{Event, Reply, Request, SecretsRequest, TrustProfileName};

    use super::*;

    fn work() -> TrustProfileName {
        TrustProfileName::try_from("work").expect("a profile name")
    }

    #[test]
    fn a_message_decodes_as_what_was_encoded() {
        let asked = encode(
            "request",
            &Request::from(SecretsRequest::SecretList { profile: work() }),
        )
        .expect("encoded");
        let Request::Secrets(SecretsRequest::SecretList { profile }) =
            decode("request", &asked).expect("decoded")
        else {
            panic!("another request");
        };
        assert_eq!(profile, work());

        let answered = encode("reply", &Reply::SnippetAdd { success: true }).expect("encoded");
        assert!(matches!(
            decode("reply", &answered),
            Ok(Reply::SnippetAdd { success: true })
        ));

        let published = encode("event", &Event::WmOverlayShown).expect("encoded");
        assert!(matches!(
            decode("event", &published),
            Ok(Event::WmOverlayShown)
        ));
    }

    #[test]
    fn bytes_after_a_message_are_refused() {
        let mut published = encode("event", &Event::WmOverlayShown).expect("encoded");
        published.push(0);
        assert!(matches!(
            decode::<Event>("event", &published),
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
            "request",
            &Request::from(SecretsRequest::SecretList { profile: work() }),
        )
        .expect("encoded");
        assert!(decode::<Request>("request", &asked[..asked.len() - 1]).is_err());
        assert!(decode::<Request>("request", &[]).is_err());
    }
}
