use sesame_storage_types::v1::digest::ContentDigest;
use sesame_storage_types::v1::ids::IdempotencyKey;
use sesame_types::v1::exact::test_seams::{BYTES, TEXT, refuses, string, vector};

#[test]
fn content_binding_rejects_truncated_and_oversized_digests() {
    for length in [0, 1, 31, 33, 64] {
        refuses::<ContentDigest>(&string(BYTES, &vec![0; length]));
    }
    vector(
        &ContentDigest::from_bytes([17; 32]),
        &string(BYTES, &[17; 32]),
    );
    // The array of 32 integers, and a text of 32 characters.
    refuses::<ContentDigest>(&[&[0x98, 0x20][..], &[17; 32]].concat());
    refuses::<ContentDigest>(&string(TEXT, &[b'a'; 32]));
}

#[test]
fn idempotency_key_rejects_nil_placeholder() {
    refuses::<IdempotencyKey>(&string(BYTES, &[0; 16]));
    let id = uuid::Uuid::from_u128(1);
    vector(
        &IdempotencyKey::new(id).unwrap(),
        &string(BYTES, id.as_bytes()),
    );
    // The identifier spelled as a report spells it.
    refuses::<IdempotencyKey>(&string(TEXT, id.to_string().as_bytes()));
}
