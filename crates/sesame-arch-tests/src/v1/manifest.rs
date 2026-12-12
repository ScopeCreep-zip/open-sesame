use std::path::{Path, PathBuf};

use super::diagnostic::{InspectionError, read};

#[derive(Debug, Clone)]
pub struct Dependency {
    pub alias: String,
    pub package: String,
    pub kind: String,
    pub target: Option<String>,
    pub path: Option<PathBuf>,
    pub features: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub path: PathBuf,
    pub name: String,
    pub dependencies: Vec<Dependency>,
    pub value: toml::Table,
}

/// Read and decode a manifest with path-bound diagnostics.
///
/// # Errors
/// Returns source-read failures or invalid TOML.
pub fn parse(path: &Path) -> Result<toml::Table, InspectionError> {
    toml::from_str(&read(path)?).map_err(|error: toml::de::Error| InspectionError::Parse {
        path: path.into(),
        detail: error.to_string(),
    })
}

/// Load package identity and resolve declared and inherited dependency metadata.
///
/// # Errors
/// Returns manifest read/parse failures, missing package identity, malformed
/// dependency/target tables, or unresolved inherited dependencies.
pub fn load(
    path: &Path,
    workspace: &toml::Table,
    root: &Path,
) -> Result<Manifest, InspectionError> {
    let value = parse(path)?;
    let name = value
        .get("package")
        .and_then(|v| v.get("name"))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| InspectionError::Coverage(format!("{} lacks package.name", path.display())))?
        .to_owned();
    let mut dependencies = Vec::new();
    collect(&value, None, workspace, root, path, &mut dependencies)?;
    if let Some(targets) = value.get("target").and_then(toml::Value::as_table) {
        for (target, table) in targets {
            let table = table.as_table().ok_or_else(|| {
                InspectionError::Coverage(format!("invalid target table in {}", path.display()))
            })?;
            collect(
                table,
                Some(target),
                workspace,
                root,
                path,
                &mut dependencies,
            )?;
        }
    }
    Ok(Manifest {
        path: path.into(),
        name,
        dependencies,
        value,
    })
}

fn collect(
    table: &toml::Table,
    target: Option<&str>,
    workspace: &toml::Table,
    root: &Path,
    manifest: &Path,
    output: &mut Vec<Dependency>,
) -> Result<(), InspectionError> {
    for kind in ["dependencies", "build-dependencies", "dev-dependencies"] {
        let Some(deps) = table.get(kind) else {
            continue;
        };
        let deps = deps.as_table().ok_or_else(|| {
            InspectionError::Coverage(format!("invalid {kind} in {}", manifest.display()))
        })?;
        for (alias, declaration) in deps {
            let inherited =
                declaration.get("workspace").and_then(toml::Value::as_bool) == Some(true);
            let effective = if inherited {
                workspace
                    .get("workspace")
                    .and_then(|v| v.get("dependencies"))
                    .and_then(|v| v.get(alias))
                    .ok_or_else(|| {
                        InspectionError::Coverage(format!(
                            "{} inherits missing dependency {alias}",
                            manifest.display()
                        ))
                    })?
            } else {
                declaration
            };
            let package = effective
                .get("package")
                .and_then(toml::Value::as_str)
                .unwrap_or(alias)
                .to_owned();
            let path = effective
                .get("path")
                .and_then(toml::Value::as_str)
                .map(|p| {
                    if inherited {
                        root.join(p)
                    } else {
                        manifest.parent().unwrap_or(root).join(p)
                    }
                });
            let mut features = Vec::new();
            for entry in [effective, declaration] {
                if let Some(values) = entry.get("features").and_then(toml::Value::as_array) {
                    features.extend(
                        values
                            .iter()
                            .filter_map(toml::Value::as_str)
                            .map(str::to_owned),
                    );
                }
            }
            features.sort();
            features.dedup();
            output.push(Dependency {
                alias: alias.clone(),
                package,
                kind: kind.into(),
                target: target.map(str::to_owned),
                path,
                features,
            });
        }
    }
    Ok(())
}
