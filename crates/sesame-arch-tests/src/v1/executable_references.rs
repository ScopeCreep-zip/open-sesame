use super::diagnostic::Diagnostic;
use super::diagnostic::{InspectionError, read};
use super::manifest::Manifest;
use std::path::Path;

pub fn check(manifests: &[Manifest]) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    for manifest in manifests {
        let expected = if manifest.name.starts_with("sesame-daemon-") {
            Some(manifest.name.as_str())
        } else {
            match manifest.name.as_str() {
                "sesame-cli" => Some("sesame"),
                "sesame-storage-helper" => Some("sesame-storage-helper"),
                "sesame-storage-mounter" => Some("sesame-storage-mounter"),
                "sesame-storage-session-enter" => Some("sesame-storage-session-enter"),
                _ => None,
            }
        };
        if let Some(expected) = expected {
            let bins = manifest.value.get("bin").and_then(toml::Value::as_array);
            let names: Vec<_> = bins
                .into_iter()
                .flatten()
                .filter_map(|b| b.get("name").and_then(toml::Value::as_str))
                .collect();
            if names != [expected] {
                diagnostics.push(Diagnostic::new(
                    &manifest.path,
                    0,
                    "binary-identity",
                    format!("expected sole explicit executable {expected}; found {names:?}"),
                ));
            }
        }
    }
    diagnostics
}

/// Inventory executable references in deployment inputs; generated build output
/// is checked by its producer/packaging acceptance rather than scanned as source.
///
/// # Errors
/// Returns traversal or source-read failures, and rejects deployment symlinks
/// whose contents cannot be included in the inspected inventory.
pub fn integration(root: &Path) -> Result<Vec<Diagnostic>, InspectionError> {
    fn walk(path: &Path, output: &mut Vec<Diagnostic>) -> Result<(), InspectionError> {
        let metadata = std::fs::symlink_metadata(path).map_err(|source| InspectionError::Io {
            path: path.into(),
            source,
        })?;
        if metadata.file_type().is_symlink() {
            return Err(InspectionError::Coverage(format!(
                "deployment input symlink: {}",
                path.display()
            )));
        }
        if metadata.is_dir() {
            for entry in std::fs::read_dir(path).map_err(|source| InspectionError::Io {
                path: path.into(),
                source,
            })? {
                let entry = entry.map_err(|source| InspectionError::Io {
                    path: path.into(),
                    source,
                })?;
                if matches!(
                    entry.file_name().to_str(),
                    Some("target" | ".git" | "fixtures")
                ) {
                    continue;
                }
                walk(&entry.path(), output)?;
            }
        } else if metadata.is_file() {
            let extension = path.extension().and_then(|s| s.to_str());
            if !matches!(
                extension,
                None | Some(
                    "rs" | "toml"
                        | "sh"
                        | "nix"
                        | "service"
                        | "socket"
                        | "target"
                        | "plist"
                        | "yml"
                        | "yaml"
                        | "install"
                )
            ) {
                return Ok(());
            }
            for (index, line) in read(path)?.lines().enumerate() {
                for token in
                    line.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_')))
                {
                    if matches!(
                        token,
                        "daemon-profile"
                            | "daemon-secrets"
                            | "daemon-launcher"
                            | "daemon-snippets"
                            | "daemon-clipboard"
                            | "daemon-input"
                            | "daemon-wm"
                            | "sesame-workspace-helper"
                            | "sesame-workspace-mounter"
                    ) {
                        output.push(Diagnostic::new(path, index + 1, "obsolete-executable-reference", format!("replace {token} with its self-describing sesame executable identity")));
                    }
                }
            }
        }
        Ok(())
    }
    let mut output = Vec::new();
    for relative in [
        "contrib",
        "scripts",
        "nix",
        "aur",
        ".github/workflows",
        "crates/xtask/src",
    ] {
        walk(&root.join(relative), &mut output)?;
    }
    Ok(output)
}
