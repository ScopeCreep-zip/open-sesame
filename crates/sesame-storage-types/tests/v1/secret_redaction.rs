use dcbor::bounded::{Ceilings, governance::Governor};
use sesame_storage_types::v1::authorization::AuthorizationExternalFormBytes;

#[test]
fn external_form_diagnostics_do_not_echo_credential_material() {
    let proof = AuthorizationExternalFormBytes::new([173; 32]);
    assert_eq!(
        format!("{proof:?}"),
        "AuthorizationExternalFormBytes([REDACTED])"
    );
    let governor = Governor::new(Ceilings::UNLIMITED);
    let mut scope = governor.serialization(Ceilings::UNLIMITED);
    // A proof one byte short, the material as a text, and as an array of
    // numbers: each is refused, and no refusal shows a byte of it.
    let short = [&[0x58, 0x1f][..], &[173; 31]].concat();
    let text = [&[0x78, 0x3c][..], "secret-material".repeat(4).as_bytes()].concat();
    let numbers = [&[0x98, 0x20][..], &[0x18, 173].repeat(32)].concat();
    for wire in [short, text, numbers] {
        let Err(refusal) = scope.decode::<AuthorizationExternalFormBytes>(&wire) else {
            panic!("a malformed proof was decoded");
        };
        let shown = format!("{refusal:?}");
        assert!(!shown.contains("secret-material"), "{shown}");
        assert!(!shown.contains("173"), "{shown}");
    }
}
