#[test]
fn repository_obeys_architecture() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("crate beneath repository/crates");
    let report =
        sesame_arch_tests::v1::check_repository(root).expect("complete architecture inspection");
    assert!(report.passed(), "{}", report.text());
}
