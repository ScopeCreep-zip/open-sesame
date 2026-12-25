#[test]
fn capability_names_are_unique() {
    trybuild::TestCases::new().compile_fail("tests/ui/duplicate_capability.rs");
}

#[test]
fn capability_codes_are_unique() {
    trybuild::TestCases::new().compile_fail("tests/ui/duplicate_code.rs");
}

#[test]
fn capability_codes_are_contiguous() {
    trybuild::TestCases::new().compile_fail("tests/ui/skipped_code.rs");
}

#[test]
fn helper_calls_require_a_gate() {
    trybuild::TestCases::new().compile_fail("tests/ui/missing_gate.rs");
}

#[test]
fn negotiation_cannot_require_a_negotiated_capability() {
    trybuild::TestCases::new().compile_fail("tests/ui/gated_negotiation.rs");
}

#[test]
fn helper_calls_require_their_declared_response() {
    trybuild::TestCases::new().compile_fail("tests/ui/wrong_response.rs");
}

#[test]
fn helper_requests_cannot_introduce_boxed_storage() {
    trybuild::TestCases::new().compile_fail("tests/ui/boxed_request.rs");
}
