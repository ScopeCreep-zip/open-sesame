//! The packaged mount sandbox must permit the launcher's persistent writes.

use sesame_layout::v1::Layout;
use sesame_types::v1::TrustProfileName;
use std::path::Path;

#[test]
fn frecency_is_inside_a_packaged_writable_directory() {
    let root = Path::new("/session");
    let layout = Layout::under(root);
    let profile = TrustProfileName::try_from("work").unwrap();
    let database = layout.frecency_db(&profile).unwrap();
    let unit = include_str!("../../../../contrib/systemd/open-sesame-launcher.service");
    let writable: Vec<_> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("ReadWritePaths="))
        .flat_map(str::split_whitespace)
        .map(|path| {
            path.replace("%E", "/session/config")
                .replace("%t", "/session/runtime")
        })
        .collect();
    assert!(
        writable.iter().any(|path| database.starts_with(path)),
        "{} is outside {writable:?}",
        database.display()
    );
    assert!(
        unit.lines()
            .any(|line| line == "ConfigurationDirectory=pds"),
        "systemd must create the writable configuration directory"
    );
}
