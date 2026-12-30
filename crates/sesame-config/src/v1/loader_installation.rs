//! Installation identity file I/O (`Layout::installation_file`).

use sesame_layout::v1::Layout;

use crate::v1::loader::{path_error, read_optional, utf8};

/// The installation identity from `installation.toml`, or `None` before
/// `sesame init` has created it.
///
/// # Errors
///
/// The layout errors, and `sesame_types::v1::Error::Config` naming the file when
/// it exists but cannot be read or does not parse.
pub fn load_installation(
    layout: &Layout,
) -> sesame_types::v1::Result<Option<crate::v1::schema::InstallationConfig>> {
    crate::v1::transaction::consistent(layout, || read_installation(layout))
}

fn read_installation(
    layout: &Layout,
) -> sesame_types::v1::Result<Option<crate::v1::schema::InstallationConfig>> {
    let path = layout.installation_file()?;
    read_optional(&path)?
        .as_deref()
        .map(|bytes| parse_installation(&path, bytes))
        .transpose()
}

/// The installation identity `bytes` of `path` hold, checked to be one.
pub(crate) fn parse_installation(
    path: &std::path::Path,
    bytes: &[u8],
) -> sesame_types::v1::Result<crate::v1::InstallationConfig> {
    let input = utf8(path, bytes)?;
    toml::from_str(input).map_err(|error| {
        const DETAIL: &str = "invalid installation identity";
        let Some(span) = error.span() else {
            return path_error(path, DETAIL);
        };
        let Some(prefix) = input.get(..span.start) else {
            return path_error(path, format_args!("{DETAIL} at bytes {span:?}"));
        };
        let line = prefix.matches('\n').count() + 1;
        let column = prefix
            .rsplit_once('\n')
            .map_or(prefix, |(_, last)| last)
            .chars()
            .count()
            + 1;
        path_error(
            path,
            format_args!("{DETAIL} at line {line}, column {column}"),
        )
    })
}

/// The machine ID from `Layout::machine_id_file`, or `None` when the
/// platform has no such file, the file is absent, or it is empty (an
/// image whose ID is not yet established, machine-id(5)).
///
/// # Errors
///
/// `sesame_types::v1::Error::Config` naming the file when it exists but cannot
/// be read.
pub fn read_machine_id(layout: &Layout) -> sesame_types::v1::Result<Option<String>> {
    let Some(path) = layout.machine_id_file() else {
        return Ok(None);
    };
    let Some(bytes) = read_optional(path)? else {
        return Ok(None);
    };
    let machine_id = utf8(path, &bytes)?.trim();
    Ok((!machine_id.is_empty()).then(|| machine_id.to_owned()))
}

/// Write installation identity to `installation.toml` atomically,
/// owner-only.
///
/// # Errors
///
/// Returns an error if the config directory cannot be determined, or
/// serialization or file I/O fails.
pub fn write_installation(
    layout: &Layout,
    config: &crate::v1::schema::InstallationConfig,
) -> sesame_types::v1::Result<()> {
    let path = layout.installation_file()?;
    let contents = toml::to_string_pretty(config)
        .map_err(|_| path_error(&path, "cannot encode installation identity"))?;
    let mut transaction = crate::v1::Transaction::for_update(layout)?;
    transaction.read(&path)?;
    transaction.write(&path, contents.as_bytes())?;
    transaction.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installation_config_roundtrips_through_the_layout() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        let config = crate::v1::schema::InstallationConfig::new(
            uuid::Uuid::from_u128(42),
            Some(
                sesame_types::v1::exact::identifier::ProductDomain::new("example.invalid").unwrap(),
            ),
            Some("0123abcd"),
        );
        write_installation(&layout, &config).unwrap();
        assert!(layout.installation_file().unwrap().is_file());
        let parsed = load_installation(&layout).unwrap().unwrap();
        assert_eq!(parsed, config);
        assert_eq!(
            sesame_types::v1::InstallationId::from(&parsed),
            sesame_types::v1::InstallationId::from(&config)
        );
    }

    #[test]
    fn machine_id_is_trimmed_and_empty_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        assert_eq!(read_machine_id(&layout).unwrap(), None);
        let path = layout.machine_id_file().unwrap().to_path_buf();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "\n").unwrap();
        assert_eq!(read_machine_id(&layout).unwrap(), None);
        std::fs::write(&path, "0123abcd\n").unwrap();
        assert_eq!(
            read_machine_id(&layout).unwrap().as_deref(),
            Some("0123abcd")
        );
    }

    #[test]
    fn missing_installation_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            load_installation(&Layout::under(dir.path()))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn malformed_installation_is_an_error_naming_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::under(dir.path());
        let path = layout.installation_file().unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "# café\r\nid = 'private-invalid-id'\n").unwrap();
        let err = load_installation(&layout).unwrap_err().to_string();
        assert!(err.contains(&path.display().to_string()), "{err}");
        assert!(!err.contains("private-invalid-id"));
        assert!(err.contains("line 2, column 6"), "{err}");
        assert_eq!(
            crate::v1::loader::Capture::of(&layout)
                .unwrap()
                .installation()
                .unwrap_err()
                .to_string(),
            err
        );
    }
}
