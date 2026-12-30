#[test]
fn configuration_names_are_complete() {
    trybuild::TestCases::new().compile_fail("tests/ui/missing_name.rs");
}

#[test]
fn configuration_names_are_distinct() {
    trybuild::TestCases::new().compile_fail("tests/ui/duplicate_name.rs");
}

#[test]
fn forward_configuration_names_are_distinct() {
    trybuild::TestCases::new().compile_fail("tests/ui/duplicate_forward_name.rs");
}

#[test]
fn configuration_names_follow_wire_order() {
    trybuild::TestCases::new().compile_fail("tests/ui/reordered_names.rs");
}

#[test]
fn configuration_names_are_nonempty() {
    trybuild::TestCases::new().compile_fail("tests/ui/empty_name.rs");
}

#[test]
fn a_kind_declares_each_member_once() {
    trybuild::TestCases::new().compile_fail("tests/ui/duplicate_member.rs");
}

#[test]
fn members_have_distinct_numbers() {
    trybuild::TestCases::new().compile_fail("tests/ui/duplicate_member_code.rs");
}

#[test]
fn member_numbers_are_dense() {
    trybuild::TestCases::new().compile_fail("tests/ui/skipped_member_code.rs");
}

#[test]
fn every_daemon_has_a_destination() {
    trybuild::TestCases::new().compile_fail("tests/ui/missing_destination.rs");
}

#[test]
fn a_destination_cannot_serve_two_families() {
    trybuild::TestCases::new().compile_fail("tests/ui/duplicate_destination.rs");
}

#[test]
fn every_variant_requires_a_custody_decision() {
    trybuild::TestCases::new().compile_fail("tests/ui/missing_variant.rs");
}

#[test]
fn a_variant_cannot_have_two_custody_decisions() {
    trybuild::TestCases::new().compile_fail("tests/ui/duplicate_variant.rs");
}

#[test]
fn uuid_nil_policy_is_closed() {
    trybuild::TestCases::new().compile_fail("tests/ui/unknown_nil_policy.rs");
}

#[test]
fn uuid_issuance_policy_is_closed() {
    trybuild::TestCases::new().compile_fail("tests/ui/unknown_issuance.rs");
}

#[test]
fn checked_identifiers_forbid_unchecked_construction() {
    trybuild::TestCases::new().compile_fail("tests/ui/unchecked_uuid.rs");
}

#[test]
fn observed_identifiers_cannot_be_issued() {
    trybuild::TestCases::new().compile_fail("tests/ui/issue_observed.rs");
}

#[test]
fn opaque_identifiers_cannot_be_displayed() {
    trybuild::TestCases::new().compile_fail("tests/ui/display_opaque.rs");
}
