//! What the call table refuses to compile. The capability kind's own
//! numbering is `sesame-types`'s, checked where `members!` declares it.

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
