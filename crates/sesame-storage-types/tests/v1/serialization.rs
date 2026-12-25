use sesame_storage_types::v1::digest::ContentDigest;
use sesame_storage_types::v1::ids::IdempotencyKey;
use sesame_types::v1::archive;

#[test]
fn content_binding_rejects_truncated_and_oversized_digests() {
    for length in [0, 1, 31, 33, 64] {
        assert!(
            archive::decode::<ContentDigest>(&serde_json::to_vec(&vec![0; length]).unwrap())
                .is_err()
        );
    }
    let digest = ContentDigest::from_bytes([17; 32]);
    let decoded: ContentDigest = archive::decode(&serde_json::to_vec(&digest).unwrap()).unwrap();
    assert_eq!(decoded, digest);
}

#[test]
fn idempotency_key_rejects_nil_placeholder() {
    assert!(
        archive::decode::<IdempotencyKey>(br#""00000000-0000-0000-0000-000000000000""#).is_err()
    );
}
