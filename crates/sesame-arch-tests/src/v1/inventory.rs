use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::diagnostic::{Diagnostic, InspectionError};
use super::manifest::{self, Manifest};
use super::roles;

pub struct Inventory {
    pub root: PathBuf,
    pub crates: Vec<Manifest>,
    pub diagnostics: Vec<Diagnostic>,
}

/// List inspected child directories in deterministic order.
///
/// # Errors
/// Returns directory-entry or file-type inspection failures and rejects symlinks.
pub fn directories(path: &Path) -> Result<Vec<PathBuf>, InspectionError> {
    let entries = std::fs::read_dir(path).map_err(|source| InspectionError::Io {
        path: path.into(),
        source,
    })?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| InspectionError::Io {
            path: path.into(),
            source,
        })?;
        let kind = entry.file_type().map_err(|source| InspectionError::Io {
            path: entry.path(),
            source,
        })?;
        if kind.is_symlink() {
            return Err(InspectionError::Coverage(format!(
                "symlink in inspected tree: {}",
                entry.path().display()
            )));
        }
        if kind.is_dir() {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Inventory product crates against explicitly declared workspace members.
///
/// # Errors
/// Returns filesystem or manifest failures and rejects incomplete membership
/// declarations, unsupported globs, empty inventories, or unclassified packages.
pub fn load(root: &Path) -> Result<Inventory, InspectionError> {
    let root = root.canonicalize().map_err(|source| InspectionError::Io {
        path: root.into(),
        source,
    })?;
    let workspace = manifest::parse(&root.join("Cargo.toml"))?;
    let members = workspace
        .get("workspace")
        .and_then(|v| v.get("members"))
        .and_then(toml::Value::as_array)
        .ok_or_else(|| InspectionError::Coverage("workspace.members missing".into()))?;
    let mut declared = BTreeSet::new();
    for member in members {
        let member = member
            .as_str()
            .ok_or_else(|| InspectionError::Coverage("non-string workspace member".into()))?;
        if member.contains(['*', '?', '[']) {
            return Err(InspectionError::Coverage(
                "workspace member globs require explicit expansion support".into(),
            ));
        }
        declared.insert(root.join(member));
    }
    let mut crates = Vec::new();
    let mut diagnostics = Vec::new();
    let directories = directories(&root.join("crates"))?;
    if directories.is_empty() {
        return Err(InspectionError::Coverage(
            "no product crates discovered".into(),
        ));
    }
    for directory in &directories {
        if !declared.contains(directory) {
            diagnostics.push(Diagnostic::new(
                directory,
                0,
                "workspace-membership",
                "crate is not a workspace member",
            ));
        }
        let item = manifest::load(&directory.join("Cargo.toml"), &workspace, &root)?;
        if directory.file_name().and_then(|s| s.to_str()) != Some(item.name.as_str()) {
            diagnostics.push(Diagnostic::new(
                &item.path,
                0,
                "package-directory",
                format!("package {} must equal directory name", item.name),
            ));
        }
        if roles::classify(&item.name).is_none() {
            return Err(InspectionError::Coverage(format!(
                "unclassified package {}",
                item.name
            )));
        }
        crates.push(item);
    }
    for member in declared {
        if !directories.contains(&member) {
            diagnostics.push(Diagnostic::new(
                member,
                0,
                "workspace-membership",
                "member is outside the product crate inventory",
            ));
        }
    }
    Ok(Inventory {
        root,
        crates,
        diagnostics,
    })
}
