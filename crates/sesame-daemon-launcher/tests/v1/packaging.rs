//! The packaged unit must give the launcher the directory of its
//! persistent writes.

use sesame_layout::v1::Layout;
use sesame_types::v1::TrustProfileName;
use std::path::Path;

/// The unit states the configuration directory the frecency databases are
/// under, owner-only, so the service manager creates it. The unit states
/// no writable path of a mount namespace: a user's service manager makes
/// that namespace in a user namespace the user owns.
#[test]
fn frecency_is_inside_the_directory_the_unit_creates() {
    let root = Path::new("/session");
    let layout = Layout::under(root);
    let profile = TrustProfileName::try_from("work").unwrap();
    let database = layout.frecency_db(&profile).unwrap();
    let unit = include_str!("../../../../contrib/systemd/open-sesame-launcher.service");
    let created: Vec<_> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("ConfigurationDirectory="))
        .flat_map(str::split_whitespace)
        .map(|directory| layout.config_dir().unwrap().with_file_name(directory))
        .collect();
    assert!(
        created.iter().any(|path| database.starts_with(path)),
        "{} is outside {created:?}",
        database.display()
    );
    assert!(
        unit.lines()
            .any(|line| line == "ConfigurationDirectoryMode=0700"),
        "the configuration directory is the owner's alone"
    );
    assert!(
        !unit.lines().any(|line| line.starts_with("ReadWritePaths=")),
        "a writable path is a mount namespace setting"
    );
}
