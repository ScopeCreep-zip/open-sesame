//! Lease issuance, listing, and stage attachment messages.
//!
//! A lease is held by a descriptor, not a secret: the helper's reply to
//! [`IssueLeaseRequest`] carries one, and the hold ends when the last
//! process holding it closes it, whatever ended that process. The stage
//! receives the attach token, never the hold. Process and workload
//! identities are derived by the helper from the stage's own authenticated
//! connection.

use dcbor::{CBORBoundedDecodable, CBORBoundedEncodable};
use sesame_storage_types::v1::ids::IdempotencyKey;
use sesame_storage_types::v1::session::{LeaseReference, SessionStatus};
use sesame_types::v1::FixedSecret;
use sesame_types::v1::exact::duration::WallTime;

secret_debug!(StageRequest, AttachToken, AttachRequest, IssueLeaseResponse);

/// Private CLI-to-stage handoff, never a helper wire envelope. A closed
/// record.
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::session::StageRequest;
/// use sesame_types::v1::exact::{self, driver::Scope};
/// fn leak(scope: &Scope<'_, StageRequest>, value: &StageRequest) {
///     let _ = exact::encode_bounded(scope, value);
/// }
/// ```
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct StageRequest {
    #[cbor(n = 0)]
    pub protocol_version: u32,
    #[cbor(n = 1)]
    pub attach: AttachRequest,
}

impl sesame_types::v1::exact::driver::Contract for StageRequest {
    const BYTES: usize = 16 * 1024;
}

/// Single-use stage credential. Issuance, expiry, and consumption are helper
/// responsibilities; constructing this representation grants no authority.
/// It travels inside the issue reply and the stage handoff only: a byte
/// string of exactly 32 bytes, held inline, erased when released and never
/// shown by its `Debug`.
///
/// ```compile_fail,E0271
/// use sesame_storage_protocol::v1::session::AttachToken;
/// use sesame_types::v1::exact::{self, driver::{Carries, Scope}};
/// fn leak(scope: &Scope<'_, impl Carries<AttachToken>>, value: &AttachToken) {
///     let _ = exact::encode_bounded(scope, value);
/// }
/// ```
#[derive(PartialEq, Eq, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AttachToken(FixedSecret<32>);

#[cfg(test)]
const _: fn(FixedSecret<32>) -> AttachToken = AttachToken;

impl AttachToken {
    /// Fill the guarded credential without a separate entropy buffer.
    ///
    /// # Errors
    /// Wipes partial output and propagates the source's failure.
    pub fn try_generate<E>(fill: impl FnOnce(&mut [u8; 32]) -> Result<(), E>) -> Result<Self, E> {
        FixedSecret::try_filled(fill).map(Self)
    }

    #[must_use]
    pub fn from_entropy(bytes: [u8; 32]) -> Self {
        Self(FixedSecret::new(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

/// Ask for a lease. The key is the caller's name for it: the lease is
/// issued once under a key, and a second issuance under the same key is
/// refused, so a caller that lost the reply never holds two.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct IssueLeaseRequest {
    #[cbor(n = 0)]
    pub idempotency_key: IdempotencyKey,
}

/// The lease issued. The record carrying this reply also carries the
/// hold: one descriptor, which the caller keeps open for as long as it
/// holds the lease and passes to whatever must hold it with it.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct IssueLeaseResponse {
    #[cbor(n = 0)]
    pub lease: LeaseReference,
    #[cbor(n = 1)]
    pub token: AttachToken,
    #[cbor(n = 2)]
    pub status: SessionStatus,
}

/// List the leases the asker holds; every lease for the administrator.
/// A closed record of no field: the empty map.
#[derive(Debug, Clone, Default, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ListLeasesRequest {}

/// One lease as its record holds it.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct LeaseSummary {
    #[cbor(n = 0)]
    pub lease: LeaseReference,
    #[cbor(n = 1)]
    pub status: SessionStatus,
    /// When the helper issued the lease, by its own clock.
    #[cbor(n = 2)]
    pub issued_at: WallTime,
}

#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct ListLeasesResponse {
    #[cbor(n = 0)]
    pub leases: Vec<LeaseSummary>,
}

/// Attachment intent, with no caller-supplied PID, cgroup, or mount path.
#[derive(CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AttachRequest {
    #[cbor(n = 0)]
    pub lease: LeaseReference,
    #[cbor(n = 1)]
    pub token: AttachToken,
}

/// Returned only after the helper durably records verified stage membership.
/// Clients still validate the status and exact lease before proceeding.
#[derive(Debug, Clone, CBORBoundedEncodable, CBORBoundedDecodable)]
pub struct AttachResponse {
    #[cbor(n = 0)]
    pub lease: LeaseReference,
    #[cbor(n = 1)]
    pub status: SessionStatus,
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcbor::bounded::{Ceilings, governance::Governor};
    use sesame_storage_types::v1::ids::{Generation, LeaseId};
    use sesame_types::v1::exact::test_seams::{BYTES, complete, refuses, string};
    use sesame_types::v1::fixed_secret_releases;

    /// The lease `0190a5d8-0000-7000-8000-000000000001`, first issuance.
    fn lease() -> LeaseReference {
        let id = uuid::Uuid::from_u128(0x0190_a5d8_0000_7000_8000_0000_0000_0001);
        LeaseReference {
            lease_id: LeaseId::new(id).unwrap(),
            generation: Generation::INITIAL,
        }
    }

    /// `{0: lease id, 1: 0}`: [`lease`] as it is encoded.
    fn lease_wire() -> Vec<u8> {
        [
            &[0xa2, 0x00][..],
            &string(BYTES, lease().lease_id.as_uuid().as_bytes()),
            &[0x01, 0x00],
        ]
        .concat()
    }

    /// A token of `length` bytes of `7`, as a byte string.
    fn token_wire(length: usize) -> Vec<u8> {
        string(BYTES, &vec![7; length])
    }

    #[test]
    fn handoff_releases_the_wire_token_before_publishing_the_helper_request() {
        let mut handoff = StageRequest {
            protocol_version: super::super::PROTOCOL_VERSION,
            attach: AttachRequest {
                lease: lease(),
                token: AttachToken::from_entropy([173; 32]),
            },
        };
        let owner = sesame_types::v1::exact::driver::Governance::start();
        let scope = owner.scope();
        let bytes = handoff.encode(&scope).unwrap();
        // The count starts here.
        let _ = fixed_secret_releases();
        let outgoing = StageRequest::decode(&scope, bytes.as_ref()).unwrap();
        // The decoded handoff's token is erased and gone; the outgoing copy
        // is another.
        assert_eq!(fixed_secret_releases(), (1, true));
        drop(bytes);
        assert_eq!(outgoing.lease, handoff.attach.lease);
        assert_eq!(outgoing.token.as_bytes(), handoff.attach.token.as_bytes());
        drop(outgoing);
        assert_eq!(fixed_secret_releases(), (1, true));

        handoff.protocol_version -= 1;
        let refused = AttachRequest::try_from(&handoff).unwrap_err();
        assert_eq!(
            refused.codec_class(),
            sesame_types::v1::exact::DecodeError::Unsupported
        );
        assert_eq!(fixed_secret_releases(), (0, true));
        drop(handoff);
        assert_eq!(fixed_secret_releases(), (1, true));
    }

    #[test]
    fn credential_is_wiped_once_on_refusal_and_release() {
        // The count starts here.
        let _ = fixed_secret_releases();
        // An entropy source that fails after any prefix.
        for length in 0..=32 {
            let result = AttachToken::try_generate(|bytes| {
                bytes[..length].fill(173);
                Err(())
            });
            assert!(result.is_err());
            assert_eq!(fixed_secret_releases(), (1, true), "{length}");
        }
        // A token of another length never reaches storage.
        for length in [0, 31, 33] {
            refuses::<AttachToken>(&token_wire(length));
        }
        refuses::<AttachToken>(&[&[0x98, 0x20][..], &[7; 32]].concat());
        assert_eq!(fixed_secret_releases(), (0, true));
        // `{0: lease, 1: token, 2: 0}`: the field after the token is no
        // status, so the token already built is erased and released.
        let rejected = [
            &[0xa3, 0x00][..],
            &lease_wire(),
            &[0x01],
            &token_wire(32),
            &[0x02, 0x00],
        ]
        .concat();
        let mut codec = Governor::new(Ceilings::UNLIMITED).serialization(Ceilings::UNLIMITED);
        assert!(codec.decode::<IssueLeaseResponse>(&rejected).is_err());
        assert_eq!(fixed_secret_releases(), (1, true));
        // A decoded token is held until its owner is dropped, then erased.
        let held = codec.decode::<AttachToken>(&token_wire(32)).unwrap();
        assert_eq!(held.value().as_bytes(), &[7; 32]);
        assert_eq!(fixed_secret_releases(), (0, true));
        drop(held);
        assert_eq!(fixed_secret_releases(), (1, true));
    }

    #[test]
    fn an_attachment_names_its_lease_and_carries_its_token() {
        // `{0: lease, 1: token}`.
        let wire = [&[0xa2, 0x00][..], &lease_wire(), &[0x01], &token_wire(32)].concat();
        complete(&wire, |attach: &AttachRequest| {
            assert_eq!(attach.lease, lease());
            assert_eq!(attach.token.as_bytes(), &[7; 32]);
            assert_eq!(format!("{attach:?}"), "AttachRequest([REDACTED])");
        });
        // A process identifier beside them.
        refuses::<AttachRequest>(
            &[
                &[0xa3, 0x00][..],
                &lease_wire(),
                &[0x01],
                &token_wire(32),
                &[0x02, 0x07],
            ]
            .concat(),
        );
        // A listing asks nothing: the empty map, and no field.
        complete(&[0xa0], |_: &ListLeasesRequest| {});
        refuses::<ListLeasesRequest>(&[0xa1, 0x00, 0x00]);
    }
}
