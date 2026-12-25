use sesame_storage_types::v1::authorization::AuthorizationExternalFormBytes;

#[test]
fn external_form_diagnostics_do_not_echo_credential_material() {
    let proof = AuthorizationExternalFormBytes::new([173; 32]);
    assert_eq!(
        format!("{proof:?}"),
        "AuthorizationExternalFormBytes([REDACTED])"
    );
    for input in [
        format!("\"{}\"", "secret-material".repeat(4)),
        format!("[{},31337]", vec!["1"; 31].join(",")),
        "31337".into(),
    ] {
        let error =
            sesame_types::v1::archive::decode::<AuthorizationExternalFormBytes>(input.as_bytes())
                .unwrap_err()
                .to_string();
        assert!(!error.contains("secret-material"));
        assert!(!error.contains("31337"));
    }
}
