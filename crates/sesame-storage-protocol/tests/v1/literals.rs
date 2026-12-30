//! Bytes written by hand that more than one test of the protocol states: the
//! shortest payload each record admits, and the envelopes around them. A
//! payload's own form is pinned beside its type.

use sesame_types::v1::exact::test_seams::{BYTES, string};

/// An identifier that is not nil.
pub fn id() -> Vec<u8> {
    string(BYTES, b"0123456789abcdef")
}

/// A token or a proof: 32 bytes of `fill`.
pub fn secret(fill: u8) -> Vec<u8> {
    string(BYTES, &[fill; 32])
}

/// `{1: 0}`: no proof, and no interaction with the user.
pub const EVIDENCE: &[u8] = &[0xa1, 0x01, 0x00];

/// `{0: h'id', 1: 0}`: a lease's first issuance.
pub fn lease() -> Vec<u8> {
    [&[0xa2, 0x00][..], &id(), &[0x01, 0x00]].concat()
}

/// `{0: session, 1: lease, 2: boot, 3: 0, 4: 0}`: a pending session that
/// never launched.
pub fn session() -> Vec<u8> {
    [
        &[0xa5, 0x00][..],
        &id(),
        &[0x01],
        &id(),
        &[0x02],
        &id(),
        &[0x03, 0x00, 0x04, 0x00],
    ]
    .concat()
}

/// `{0: 0, 1: h'..'}`: a BLAKE3 digest of one repeated byte.
pub fn digest(fill: u8) -> Vec<u8> {
    [&[0xa2, 0x00, 0x00, 0x01][..], &string(BYTES, &[fill; 32])].concat()
}

/// `{0: 3, 1: 0, 2: log, 3: installation, 4: authority, 5: signature}`.
pub fn genesis() -> Vec<u8> {
    [
        &[0xa6, 0x00, 0x03, 0x01, 0x00, 0x02][..],
        &id(),
        &[0x03],
        &id(),
        &[0x04],
        &string(BYTES, &[5; 32]),
        &[0x05],
        &string(BYTES, &[6; 64]),
    ]
    .concat()
}

/// `{0: origin, 1: sequence, 2: head, 3: signature}`.
pub fn checkpoint(sequence: u8) -> Vec<u8> {
    [
        &[0xa4, 0x00][..],
        &digest(1),
        &[0x01, sequence, 0x02],
        &digest(1),
        &[0x03],
        &string(BYTES, &[2; 64]),
    ]
    .concat()
}

/// `[1, {0: checkpoint, 1: signature}]`: custody's acknowledgement of the
/// first checkpoint. Only a signer makes one, so it is read from its bytes.
pub fn acknowledged() -> Vec<u8> {
    numbered(
        1,
        &[
            &[0xa2, 0x00],
            &checkpoint(0),
            &[0x01],
            &string(BYTES, &[3; 64]),
        ],
    )
}

/// `[number, payload]`: a variant that carries one.
pub fn numbered(number: u8, payload: &[&[u8]]) -> Vec<u8> {
    [&[0x82, number][..], &payload.concat()].concat()
}

/// `{0: h'72', 1: body}`: the envelope of the request `r`, or of its reply.
pub fn envelope(body: &[u8]) -> Vec<u8> {
    [&[0xa2, 0x00, 0x41, b'r', 0x01][..], body].concat()
}

/// `{0: "/workspace", 1: "alice", 2: {0: 1, 1: 0}, 3: 0, 4: "Workspace",
/// 5: false, 6: 0o755, 7: 0, 8: 0}`: the default specification, its paths
/// and names byte strings.
pub const SPEC: &[u8] = b"\xa9\x00\x4a/workspace\x01\x45alice\x02\xa2\x00\x01\x01\x00\x03\x00\
    \x04\x49Workspace\x05\xf4\x06\x19\x01\xed\x07\x00\x08\x00";

/// `{0: 2, 1: 3, 2: 4, 3: 3, 4: 2, 5: 5, 6: 1, 7: {0: true, 1: false,
/// 2: true, 3: false, 4: true}, 8: []}`: an observation whose seven states
/// are bare numbers, with its five capabilities and no diagnostic.
pub const STATE: &[u8] = &[
    0xa9, 0x00, 0x02, 0x01, 0x03, 0x02, 0x04, 0x03, 0x03, 0x04, 0x02, 0x05, 0x05, 0x06, 0x01, 0x07,
    0xa5, 0x00, 0xf5, 0x01, 0xf4, 0x02, 0xf5, 0x03, 0xf4, 0x04, 0xf5, 0x08, 0x80,
];

/// `{0: plan …0001, 1: token, 2: digest, 3: digest, 4: [0], 5: [], 6: 1,
/// 7: 4, 8: 0, 9: {0: 0, 1: 0}, 10: []}`: a plan of one effect under a
/// token of 32 bytes of `7`, expiring at the epoch.
pub fn plan() -> Vec<u8> {
    [
        &[0xab, 0x00, 0x50][..],
        &[0; 15],
        &[0x01, 0x01],
        &secret(7),
        &[0x02],
        &secret(1),
        &[0x03],
        &secret(2),
        &[
            0x04, 0x81, 0x00, 0x05, 0x80, 0x06, 0x01, 0x07, 0x04, 0x08, 0x00,
        ],
        &[0x09, 0xa2, 0x00, 0x00, 0x01, 0x00, 0x0a, 0x80],
    ]
    .concat()
}

/// `{0: operation, 1: state, 2: [], 3: [], 4: [], 5: []}`: an operation
/// that completed, deferred and warned of nothing.
pub fn outcome() -> Vec<u8> {
    [
        &[0xa6, 0x00][..],
        &id(),
        &[0x01],
        STATE,
        &[0x02, 0x80, 0x03, 0x80, 0x04, 0x80, 0x05, 0x80],
    ]
    .concat()
}

/// `[3, {0: plan, 1: token, 2: evidence}]`: apply a plan under a token of
/// 32 bytes of `0x42`.
pub fn apply(evidence: &[u8]) -> Vec<u8> {
    numbered(
        3,
        &[
            &[0xa3, 0x00],
            &id(),
            &[0x01],
            &secret(0x42),
            &[0x02],
            evidence,
        ],
    )
}

/// `[7, {0: operation, 1: evidence}]`: authorize a paused recovery.
pub fn authorize_recovery() -> Vec<u8> {
    numbered(7, &[&[0xa2, 0x00], &id(), &[0x01], EVIDENCE])
}

/// `[0, {0: 7, 1: "v"}]`: a hello of protocol 7 and build `v`.
pub const NEGOTIATE: &[u8] = &[0x82, 0x00, 0xa2, 0x00, 0x07, 0x01, 0x61, b'v'];

/// `[14, {0: code}]`: a refusal.
pub fn refusal(code: u8) -> Vec<u8> {
    vec![0x82, 0x0e, 0xa1, 0x00, code]
}
