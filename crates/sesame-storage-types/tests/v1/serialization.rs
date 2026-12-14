use sesame_storage_types::v1::digest::ContentDigest;
use sesame_storage_types::v1::ids::IdempotencyKey;

#[test]
fn content_binding_rejects_truncated_and_oversized_digests() {
    for length in [0, 1, 31, 33, 64] {
        assert!(
            serde_json::from_value::<ContentDigest>(serde_json::json!(vec![0; length])).is_err()
        );
    }
    let digest = ContentDigest::from_bytes([17; 32]);
    let decoded: ContentDigest =
        serde_json::from_value(serde_json::to_value(digest).unwrap()).unwrap();
    assert_eq!(decoded, digest);
}

#[test]
fn idempotency_key_rejects_nil_placeholder() {
    assert!(
        serde_json::from_str::<IdempotencyKey>("\"00000000-0000-0000-0000-000000000000\"",)
            .is_err()
    );
}
