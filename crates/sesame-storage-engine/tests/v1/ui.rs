#[test]
fn refusal_labels_are_unique() {
    trybuild::TestCases::new().compile_fail("tests/ui/duplicate_label.rs");
}

#[test]
fn refusal_labels_are_nonempty() {
    trybuild::TestCases::new().compile_fail("tests/ui/empty_label.rs");
}

#[test]
fn every_refusal_requires_a_label() {
    trybuild::TestCases::new().compile_fail("tests/ui/missing_label.rs");
}
