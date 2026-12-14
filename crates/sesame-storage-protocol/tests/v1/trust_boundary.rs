//! The protocol carries semantic intent, not native operations.
//!
//! What the protocol crate may link (types and nothing else: no platform
//! crate, no helper, no command line) is the architecture checker's rule,
//! held there over the resolved dependency graph
//! (`sesame-arch-tests`, `the_protocol_links_types_and_nothing_else`).

/// The protocol's source: the generation that declares `HelperOperation`.
const SOURCE: &str = include_str!("../../src/v1/mod.rs");

/// `HelperOperation` carries no executable path, shell command, or
/// environment map. A variant that adds an arbitrary `PathBuf`, a command
/// string, or an environment map fails here and forces explicit review.
#[test]
fn protocol_operations_are_semantic() {
    // A coarse scan of the enum's own declaration.
    let operation_block = SOURCE
        .find("pub enum HelperOperation")
        .expect("HelperOperation enum must exist in protocol source");
    let operation_end = SOURCE[operation_block..]
        .find("\n}")
        .map_or(SOURCE.len(), |end| operation_block + end + 2);
    let operation_source = &SOURCE[operation_block..operation_end];
    assert!(
        operation_source.contains("Negotiate("),
        "the scan covers the enum's variants"
    );

    assert!(
        !operation_source.contains("PathBuf"),
        "HelperOperation must not carry arbitrary PathBuf"
    );
    assert!(
        !operation_source.contains("Command"),
        "HelperOperation must not carry shell commands"
    );
    assert!(
        !operation_source.contains("HashMap<String, String>"),
        "HelperOperation must not carry arbitrary env maps"
    );
}
