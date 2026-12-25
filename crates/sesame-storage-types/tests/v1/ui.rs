#[test]
fn every_effect_requires_a_classification() {
    trybuild::TestCases::new().compile_fail("tests/ui/missing_effect.rs");
}

#[test]
fn an_effect_cannot_have_two_classifications() {
    trybuild::TestCases::new().compile_fail("tests/ui/duplicate_effect.rs");
}
