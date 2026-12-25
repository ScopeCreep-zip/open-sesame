//! Lease issuance, listing, and stage attachment messages.
//!
//! A lease is held by a descriptor, not a secret: the helper's reply to
//! [`IssueLeaseRequest`] carries one, and the hold ends when the last
//! process holding it closes it, whatever ended that process. The stage
//! receives the attach token, never the hold. Process and workload
//! identities are derived by the helper from the stage's own authenticated
//! connection.

use std::time::SystemTime;

use serde::{Deserialize, Deserializer, Serialize};
use sesame_storage_types::v1::ids::IdempotencyKey;
use sesame_storage_types::v1::session::{LeaseReference, SessionStatus};
use sesame_types::v1::exact::fixed::{self, Encoding};

secret_debug!(StageRequest, AttachToken, AttachRequest, IssueLeaseResponse);

/// Private CLI-to-stage handoff, never a helper wire envelope.
/// Wire keys: 0 `protocol_version`, 1 `attach`.
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::session::StageRequest;
/// use sesame_types::v1::exact::{self, driver::Scope};
/// fn leak(scope: &Scope<'_, StageRequest>, value: &StageRequest) {
///     let _ = exact::encode_bounded(scope, value);
/// }
/// ```
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageRequest {
    pub protocol_version: u32,
    pub attach: AttachRequest,
}

impl sesame_types::v1::exact::driver::Contract for StageRequest {
    const BYTES: usize = 16 * 1024;
}

/// Single-use stage credential. Issuance, expiry, and consumption are helper
/// responsibilities; constructing this representation grants no authority.
/// It travels inside the issue reply and the stage handoff only, so it is
/// serialized; its `Debug` never shows it.
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::session::AttachToken;
/// use sesame_types::v1::exact::{self, driver::{Carries, Scope}};
/// fn leak(scope: &Scope<'_, impl Carries<AttachToken>>, value: &AttachToken) {
///     let _ = exact::encode_bounded(scope, value);
/// }
/// ```
#[derive(Serialize)]
#[serde(transparent)]
pub struct AttachToken([u8; 32]);

impl Drop for AttachToken {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
        #[cfg(test)]
        RELEASES.with(|count| {
            assert!(self.0.iter().all(|byte| *byte == 0));
            count.set(count.get() + 1);
        });
    }
}

impl zeroize::ZeroizeOnDrop for AttachToken {}

#[cfg(test)]
std::thread_local! {
    static RELEASES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
const _: fn([u8; 32]) -> AttachToken = AttachToken;

impl AttachToken {
    /// Fill the guarded credential without a separate entropy buffer.
    ///
    /// # Errors
    /// Wipes partial output and propagates an entropy or decoder failure.
    pub fn try_generate<E>(fill: impl FnOnce(&mut [u8; 32]) -> Result<(), E>) -> Result<Self, E> {
        let mut token = Self([0; 32]);
        fill(&mut token.0)?;
        Ok(token)
    }

    #[must_use]
    pub const fn from_entropy(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for AttachToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::try_generate(|bytes| fixed::decode_into(deserializer, Encoding::Tuple, bytes))
    }
}

#[test]
fn handoff_releases_the_wire_token_before_publishing_the_helper_request() {
    let releases = || RELEASES.with(std::cell::Cell::take);
    let mut handoff = StageRequest {
        protocol_version: super::PROTOCOL_VERSION,
        attach: AttachRequest {
            lease: sesame_types::v1::archive::decode(
                br#"{"lease_id":"0190a5d8-0000-7000-8000-000000000001","generation":13}"#,
            )
            .unwrap(),
            token: AttachToken::from_entropy([173; 32]),
        },
    };
    let owner = sesame_types::v1::exact::driver::Governance::start();
    let scope = owner.scope();
    let bytes = handoff.encode(&scope).unwrap();
    releases();
    let outgoing = StageRequest::decode(&scope, bytes.as_ref()).unwrap();
    assert_eq!(releases(), 1);
    drop(bytes);
    assert_eq!(outgoing.lease, handoff.attach.lease);
    assert_eq!(outgoing.token.as_bytes(), handoff.attach.token.as_bytes());
    drop(outgoing);
    assert_eq!(releases(), 1);

    handoff.protocol_version -= 1;
    let refused = AttachRequest::try_from(&handoff).unwrap_err();
    assert_eq!(
        refused.codec_class(),
        sesame_types::v1::exact::DecodeError::Unsupported
    );
    assert_eq!(releases(), 0);
    drop(handoff);
    assert_eq!(releases(), 1);
}

#[test]
fn credential_is_wiped_once_on_refusal_cancellation_and_release() {
    use sesame_types::v1::archive;
    use std::future::{Future, pending};
    use std::task::{Context, Waker};

    let releases = || RELEASES.with(std::cell::Cell::take);
    RELEASES.with(|count| count.set(0));
    for length in 0..=32 {
        let result = AttachToken::try_generate(|bytes| {
            bytes[..length].fill(173);
            Err(())
        });
        assert!(result.is_err());
        assert_eq!(releases(), 1);
    }
    let encoded = b"[7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7]";
    assert!(archive::decode::<AttachToken>(b"[7,7,256]").is_err());
    assert_eq!(releases(), 1);
    let rejected = [b"{\"token\":".as_slice(), encoded, b",\"lease\":null}"].concat();
    assert!(archive::decode::<AttachRequest>(&rejected).is_err());
    assert_eq!(releases(), 1);
    {
        let mut waiting = std::pin::pin!(async {
            let token = archive::decode::<AttachToken>(encoded).unwrap();
            pending::<()>().await;
            drop(token);
        });
        assert!(
            waiting
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(releases(), 0);
    }
    assert_eq!(releases(), 1);
    let token = archive::decode::<AttachToken>(encoded).unwrap();
    assert_eq!(releases(), 0);
    drop(token);
    assert_eq!(releases(), 1);
}

/// Ask for a lease. The key is the caller's name for it: the lease is
/// issued once under a key, and a second issuance under the same key is
/// refused, so a caller that lost the reply never holds two.
/// Wire key: 0 `idempotency_key`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueLeaseRequest {
    pub idempotency_key: IdempotencyKey,
}

/// The lease issued. The record carrying this reply also carries the
/// hold: one descriptor, which the caller keeps open for as long as it
/// holds the lease and passes to whatever must hold it with it.
/// Wire keys: 0 lease, 1 token, 2 status.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueLeaseResponse {
    pub lease: LeaseReference,
    pub token: AttachToken,
    pub status: SessionStatus,
}

/// List the leases the asker holds; every lease for the administrator.
/// Closed record with no wire fields.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListLeasesRequest {}

/// One lease as its record holds it.
/// Wire keys: 0 `lease`, 1 `status`, 2 `issued_at`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseSummary {
    pub lease: LeaseReference,
    pub status: SessionStatus,
    pub issued_at: SystemTime,
}

/// Wire key: 0 `leases`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListLeasesResponse {
    pub leases: Vec<LeaseSummary>,
}

/// Attachment intent, with no caller-supplied PID, cgroup, or mount path.
/// Wire keys: 0 lease, 1 token.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachRequest {
    pub lease: LeaseReference,
    pub token: AttachToken,
}

/// Returned only after the helper durably records verified stage membership.
/// Clients still validate the status and exact lease before proceeding.
/// Wire keys: 0 `lease`, 1 `status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachResponse {
    pub lease: LeaseReference,
    pub status: SessionStatus,
}
