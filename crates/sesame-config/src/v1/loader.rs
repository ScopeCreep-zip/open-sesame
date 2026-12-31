//! Configuration loading and file I/O: loading, layer merging, and the
//! filesystem helpers the installation and workspace loaders share. Every
//! location comes from `sesame_layout::v1::Layout`.

use crate::v1::schema::Config;
use sesame_layout::v1::Layout;
use std::path::{Path, PathBuf};

/// The configuration error of `path`: `<path>: <detail>`. Every
/// configuration file error is built here, so each names its file the same
/// way.
pub(crate) fn path_error(path: &Path, detail: impl std::fmt::Display) -> sesame_types::v1::Error {
    sesame_types::v1::Error::Config(format!("{}: {detail}", path.display()).into())
}

/// Whether `path` exists. A failure to determine it (permission denied on
/// a parent, for example) is an error.
pub(crate) fn exists(path: &Path) -> sesame_types::v1::Result<bool> {
    path.try_exists()
        .map_err(|e| path_error(path, format!("cannot check: {e}")))
}

/// The bytes of `path`, `None` when it does not exist; a file that exists
/// but cannot be read is an error, never absent.
pub(crate) fn read_optional(path: &Path) -> sesame_types::v1::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(path_error(path, format!("cannot read: {e}"))),
    }
}

/// `bytes`, read from `path`, as UTF-8 text.
pub(crate) fn utf8<'b>(path: &Path, bytes: &'b [u8]) -> sesame_types::v1::Result<&'b str> {
    std::str::from_utf8(bytes).map_err(|e| path_error(path, format!("not UTF-8: {e}")))
}

/// The entries directly in `dir`, sorted. A missing directory has none.
///
/// # Errors
///
/// `sesame_types::v1::Error::Config` naming `dir` when it exists but cannot be
/// listed.
pub(crate) fn entries(dir: &Path) -> sesame_types::v1::Result<Vec<PathBuf>> {
    let list_failed = |e: std::io::Error| path_error(dir, format!("cannot list: {e}"));
    let listing = match std::fs::read_dir(dir) {
        Ok(listing) => listing,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(list_failed(e)),
    };
    let mut paths = listing
        .map(|entry| entry.map(|entry| entry.path()).map_err(list_failed))
        .collect::<sesame_types::v1::Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

/// The `*.toml` files directly in `dir`, sorted (load order).
///
/// # Errors
///
/// The [`entries`] errors.
pub(crate) fn toml_files_in(dir: &Path) -> sesame_types::v1::Result<Vec<PathBuf>> {
    Ok(entries(dir)?
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect())
}

/// The configuration layers of a layout, whether or not each exists yet:
/// the one definition the loader, the editor (`crate::v1::edit`), and the
/// watcher (`crate::v1::watcher`) derive their layer sets from.
pub(crate) struct LayerSpec {
    layout: Layout,
    /// The system policy file, the highest and read-only layer: what it
    /// sets, no user layer overrides. `None` on platforms without one.
    pub(crate) policy: Option<PathBuf>,
    /// The user configuration file.
    pub(crate) user: PathBuf,
    /// The drop-in directory: its `*.toml` files, sorted, load last.
    pub(crate) drop_in_dir: PathBuf,
    profiles_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Layer {
    pub(crate) path: PathBuf,
    pub(crate) writable: bool,
    /// An override is confined to this profile; it cannot change globals.
    profile: Option<sesame_types::v1::TrustProfileName>,
}

/// The bytes of the configuration source at `path`, `None` when it does
/// not exist: the one read of a source, by the loader's capture and by an
/// edit's transaction. `layout`'s system policy is read only as the system
/// owner's file ([`read_system`]), every other source as this user's
/// ([`read_optional`]).
///
/// # Errors
///
/// The [`read_system`] and [`read_optional`] errors.
pub(crate) fn read_source(
    layout: &Layout,
    path: &Path,
) -> sesame_types::v1::Result<Option<Vec<u8>>> {
    if layout.system_policy_file() == Some(path) {
        read_system(layout, path)
    } else {
        read_optional(path)
    }
}

/// The system policy is at most this large.
const MAX_POLICY_BYTES: u64 = 1 << 20;

/// The bytes of `layout`'s system policy at `path`, `None` when it or its
/// directory does not exist. It is held to the layout's system owner
/// ([`read_held`]): root for the platform's policy, this user for the
/// policy of a layout beneath a root this user made, judged from that
/// user's home directory down as the user's own state is.
///
/// # Errors
///
/// The [`read_held`] errors.
#[cfg(unix)]
fn read_system(layout: &Layout, path: &Path) -> sesame_types::v1::Result<Option<Vec<u8>>> {
    use sesame_layout::v1::SystemOwner;
    use sesame_platform_unix::v1::custody::CustodyPolicy;
    let owner = match layout.system_owner() {
        SystemOwner::Root => CustodyPolicy::system_configuration(),
        SystemOwner::ThisUser => CustodyPolicy::user_configuration(),
    };
    read_held(path, owner)
}

/// The bytes of the policy at `path`, `None` when it or its directory does
/// not exist. It is a policy only as a `0644` file of `policy`'s owner in
/// that owner's `0755` directory, neither writable by another account, no
/// link, every directory above it the same: a file another account can
/// write is an error, never a policy.
///
/// A directory that does not exist holds no policy, whatever is above it:
/// nothing is read, so nothing above it is judged. Once it exists, a link
/// in its place included, custody judges it and every directory above it.
///
/// # Errors
///
/// `sesame_types::v1::Error::Config` naming `path` and the requirement it
/// or a directory above it fails.
#[cfg(unix)]
fn read_held(
    path: &Path,
    policy: sesame_platform_unix::v1::custody::CustodyPolicy,
) -> sesame_types::v1::Result<Option<Vec<u8>>> {
    use sesame_platform_unix::v1::custody::{CustodyError, TrustedDirectory};

    let (Some(directory), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str()))
    else {
        return Err(path_error(path, "is not a file in a directory"));
    };
    let refused = |error: CustodyError| {
        path_error(
            path,
            format!(
                "not read as the system policy, which is a 0644 file of the system owner's in \
                 its 0755 directory, no other account able to write either: {error}"
            ),
        )
    };
    match std::fs::symlink_metadata(directory) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(path_error(directory, format!("cannot check: {error}"))),
    }
    let directory = match TrustedDirectory::open(directory, policy) {
        Ok(directory) => directory,
        Err(CustodyError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(error) => return Err(refused(error)),
    };
    directory.read_file(name, MAX_POLICY_BYTES).map_err(refused)
}

/// The bytes of the system policy at `path`. This platform has no account
/// ownership to hold it to.
#[cfg(not(unix))]
fn read_system(_layout: &Layout, path: &Path) -> sesame_types::v1::Result<Option<Vec<u8>>> {
    read_optional(path)
}

impl LayerSpec {
    /// The layers of `layout`.
    ///
    /// # Errors
    ///
    /// The layout errors.
    pub(crate) fn of(layout: &Layout) -> sesame_types::v1::Result<Self> {
        Ok(Self {
            layout: layout.clone(),
            policy: layout.system_policy_file().map(Path::to_path_buf),
            user: layout.config_file()?,
            drop_in_dir: layout.config_drop_in_dir()?,
            profiles_dir: Some(layout.profiles_dir()?),
        })
    }

    pub(crate) fn workspace(layout: &Layout) -> sesame_types::v1::Result<Self> {
        Ok(Self {
            layout: layout.clone(),
            policy: None,
            user: layout.workspaces_file()?,
            drop_in_dir: layout.workspaces_drop_in_dir()?,
            profiles_dir: None,
        })
    }

    fn profiles(
        &self,
    ) -> sesame_types::v1::Result<Vec<(sesame_types::v1::TrustProfileName, PathBuf)>> {
        let Some(dir) = &self.profiles_dir else {
            return Ok(Vec::new());
        };
        entries(dir)?
            .into_iter()
            .map(|path| {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| sesame_types::v1::TrustProfileName::try_from(n).ok())
                    .ok_or_else(|| path_error(&path, "not a valid profile name"))?;
                Ok((name, path))
            })
            .collect()
    }

    /// Candidate base files plus discovered fragments and scoped
    /// overrides, lowest first: the system policy is last.
    pub(crate) fn layers(&self) -> sesame_types::v1::Result<Vec<Layer>> {
        let mut layers = vec![Layer {
            path: self.user.clone(),
            writable: true,
            profile: None,
        }];
        layers.extend(
            toml_files_in(&self.drop_in_dir)?
                .into_iter()
                .map(|path| Layer {
                    path,
                    writable: true,
                    profile: None,
                }),
        );
        for (profile, _) in self.profiles()? {
            layers.push(Layer {
                path: self.layout.profile_config_file(&profile)?,
                writable: true,
                profile: Some(profile),
            });
        }
        if let Some(path) = &self.policy {
            layers.push(Layer {
                path: path.clone(),
                writable: false,
                profile: None,
            });
        }
        Ok(layers)
    }

    /// The directories whose entries are layers: the policy file's and the
    /// user file's directories, and the drop-in directory.
    pub(crate) fn directories(&self) -> sesame_types::v1::Result<Vec<PathBuf>> {
        let mut dirs: Vec<PathBuf> = self
            .policy
            .iter()
            .chain(std::iter::once(&self.user))
            .filter_map(|file| file.parent().map(Path::to_path_buf))
            .collect();
        dirs.push(self.drop_in_dir.clone());
        if let Some(dir) = &self.profiles_dir {
            dirs.push(dir.clone());
            dirs.extend(self.profiles()?.into_iter().map(|(_, path)| path));
        }
        dirs.sort();
        dirs.dedup();
        Ok(dirs)
    }
}

/// Resolve all config paths in loading order (lowest to highest priority).
///
/// 1. User config (`Layout::config_file`)
/// 2. Drop-in fragments (`Layout::config_drop_in_dir`, `*.toml`, sorted)
/// 3. Scoped profile overrides (`Layout::profile_config_file`, sorted by profile)
/// 4. System policy (`Layout::system_policy_file`)
///
/// Only layers that exist are returned.
///
/// # Errors
///
/// The layout errors, and `sesame_types::v1::Error::Config` when a layer's
/// presence cannot be determined or `config.d` exists but cannot be listed.
pub fn resolve_config_paths(layout: &Layout) -> sesame_types::v1::Result<Vec<PathBuf>> {
    let spec = LayerSpec::of(layout)?;
    let mut paths = Vec::new();
    for layer in spec.layers()? {
        if exists(&layer.path)? {
            paths.push(layer.path);
        }
    }
    Ok(paths)
}

/// The bytes of every configuration layer present, in loading order, read
/// once: what a configuration is parsed from and what a change is detected
/// by, so the two are the same bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Capture {
    layers: Vec<(Layer, Vec<u8>)>,
    installation: (PathBuf, Option<Vec<u8>>),
}

impl Capture {
    /// Hash framed source names and bytes, independent of watcher lifetime.
    pub(crate) fn revision(&self) -> sesame_types::v1::ConfigRevision {
        let mut hash = blake3::Hasher::new();
        hash.update(b"open-sesame/config-capture/v1\0");
        let mut field = |bytes: &[u8]| {
            hash.update(&(bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        };
        for (layer, bytes) in &self.layers {
            field(layer.path.as_os_str().as_encoded_bytes());
            field(bytes);
        }
        field(self.installation.0.as_os_str().as_encoded_bytes());
        match &self.installation.1 {
            Some(bytes) => {
                field(b"present");
                field(bytes);
            }
            None => field(b"absent"),
        }
        sesame_types::v1::ConfigRevision::new(*hash.finalize().as_bytes())
    }

    /// The layers of `layout` as they are now, read outside any
    /// cooperating writer's transaction (`crate::v1::transaction::consistent`),
    /// so a capture never holds half of one. A layer removed between
    /// listing and reading is absent from the capture.
    ///
    /// # Errors
    ///
    /// The `resolve_config_paths` errors, `sesame_types::v1::Error::Config`
    /// naming a layer that cannot be read, and the `consistent` errors.
    pub(crate) fn of(layout: &Layout) -> sesame_types::v1::Result<Self> {
        crate::v1::transaction::consistent(layout, || {
            let mut layers = Vec::new();
            for layer in LayerSpec::of(layout)?.layers()? {
                if let Some(bytes) = read_source(layout, &layer.path)? {
                    layers.push((layer, bytes));
                }
            }
            let path = layout.installation_file()?;
            let bytes = read_optional(&path)?;
            Ok(Self {
                layers,
                installation: (path, bytes),
            })
        })
    }

    pub(crate) fn installation(
        &self,
    ) -> sesame_types::v1::Result<Option<crate::v1::InstallationConfig>> {
        self.installation
            .1
            .as_deref()
            .map(|bytes| {
                crate::v1::loader_installation::parse_installation(&self.installation.0, bytes)
            })
            .transpose()
    }

    /// The configuration these layers make: each merged into the layers
    /// below it with `merge_layer`, the merged document read as a
    /// [`Config`], so every key a layer leaves unset takes its compiled
    /// default. Its floors are the strictest any layer sets (`Floors`),
    /// whatever the layers' order.
    ///
    /// # Errors
    ///
    /// `sesame_types::v1::Error::Config` naming the layer that is not UTF-8, not
    /// TOML, or does not match the schema, or naming the merged
    /// configuration when it does not.
    pub(crate) fn config(&self) -> sesame_types::v1::Result<Config> {
        let mut merged = toml::Table::new();
        let mut floors = Floors::default();
        for (source, bytes) in &self.layers {
            let path = &source.path;
            let (layer, stated) =
                parse_layer(utf8(path, bytes)?).map_err(|e| path_error(path, e))?;
            if let Some(profile) = &source.profile {
                let confined = layer.len() == 1
                    && layer
                        .get("profiles")
                        .and_then(toml::Value::as_table)
                        .is_some_and(|profiles| {
                            profiles.len() == 1 && profiles.contains_key(profile.as_ref())
                        });
                if !confined {
                    return Err(path_error(
                        path,
                        format!("profile override may define only [profiles.{profile}]"),
                    ));
                }
            }
            floors.raise(path, &stated);
            merge_layer(&mut merged, layer);
        }
        let mut config: Config = merged.try_into().map_err(|e| {
            sesame_types::v1::Error::Config(format!("merged configuration is invalid: {e}").into())
        })?;
        floors.apply(&mut config);
        let errors: Vec<String> = crate::v1::validate(&config)
            .into_iter()
            .filter(|d| d.severity == crate::v1::DiagnosticSeverity::Error)
            .map(|d| d.message)
            .collect();
        if !errors.is_empty() {
            return Err(sesame_types::v1::Error::Config(errors.join("; ").into()));
        }
        Ok(config)
    }
}

/// Load configuration by merging all layers as they are now: each layer
/// from `resolve_config_paths` (lowest to highest priority) is merged into
/// the layers below it, and the merged document is read as a [`Config`],
/// so every key a layer leaves unset takes its compiled default.
///
/// # Errors
///
/// The `resolve_config_paths` errors, and `sesame_types::v1::Error::Config`
/// naming the layer that cannot be read, is not UTF-8, is not TOML, or
/// does not match the schema, or naming the merged configuration when it
/// does not.
pub fn load_config(layout: &Layout) -> sesame_types::v1::Result<Config> {
    Capture::of(layout)?.config()
}

/// The content identity of `layout`'s configuration sources as they are
/// now: the revision a watcher of the same sources accepts. Comparing a
/// daemon's accepted revision with it shows whether the daemon runs the
/// sources on disk.
///
/// # Errors
///
/// The `Capture::of` errors.
pub fn source_revision(
    layout: &Layout,
) -> sesame_types::v1::Result<sesame_types::v1::ConfigRevision> {
    Ok(Capture::of(layout)?.revision())
}

/// Keys of a profile's `[wm]` table that no longer exist, each with what
/// replaces it. The schema ignores keys it does not know: a retired key is
/// named in a warning rather than dropped unnoticed, and never stops a
/// configuration from loading (a configuration `sesame init` wrote before
/// the key was retired holds it).
const RETIRED_WM_KEYS: [(&str, &str); 2] = [
    (
        "quick_switch_threshold_ms",
        "renamed wm.dwell_ms, the dwell of Alt+Tab and Alt+Space",
    ),
    (
        "overlay_delay_ms",
        "removed: wm.dwell_ms is the one dwell of Alt+Tab and Alt+Space",
    ),
];

/// The retired keys ([`RETIRED_WM_KEYS`]) `layer` sets, each as
/// `profiles.<name>.wm.<key> is <replacement>`.
fn retired_keys(layer: &toml::Table) -> Vec<String> {
    layer
        .get("profiles")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flatten()
        .filter_map(|(profile, table)| {
            let wm = table.get("wm")?.as_table()?;
            Some(
                RETIRED_WM_KEYS
                    .iter()
                    .filter(|(key, _)| wm.contains_key(*key))
                    .map(move |(key, replacement)| {
                        format!("profiles.{profile}.wm.{key} is {replacement}")
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .flatten()
        .collect()
}

/// One configuration file as a TOML table and as the configuration it
/// states alone, checked against the schema on its own so a schema error
/// names the file that holds it. Each retired key it sets
/// ([`retired_keys`]) is logged as a warning naming its replacement, and
/// ignored.
fn parse_layer(contents: &str) -> Result<(toml::Table, Config), String> {
    let layer: toml::Table = toml::from_str(contents).map_err(|e| format!("not TOML: {e}"))?;
    for retired in retired_keys(&layer) {
        tracing::warn!(%retired, "retired configuration key ignored");
    }
    let stated = layer
        .clone()
        .try_into::<Config>()
        .map_err(|e| format!("does not match the configuration schema: {e}"))?;
    Ok((layer, stated))
}

/// The floors of a configuration, taken from every layer: a setting that
/// only tightens. A layer raises a floor and none lowers it, so the
/// result is the same in any layer order, and each floor keeps the layers
/// that set it.
#[derive(Default)]
struct Floors {
    sandbox: crate::v1::schema::SandboxConfig,
    custody: sesame_types::v1::Minimum<sesame_types::v1::AuditCustodyFloor>,
    locked: sesame_types::v1::Minimum<crate::v1::schema::ByteSize>,
}

impl Floors {
    /// Raise each floor to what the layer at `path` states.
    fn raise(&mut self, path: &Path, stated: &Config) {
        self.sandbox.raise(path, &stated.global.sandbox);
        self.custody.raise(path, &stated.global.audit.custody);
        self.locked
            .raise(path, &stated.global.memory.require_locked);
    }

    /// Set `config`'s floors to the raised ones.
    fn apply(self, config: &mut Config) {
        config.global.sandbox = self.sandbox;
        config.global.audit.custody = self.custody;
        config.global.memory.require_locked = self.locked;
    }
}

/// Merge a higher-priority `layer` into `merged`: tables merge key by key
/// at every depth, and any other value the layer sets replaces the lower
/// one. `config_version` keeps the highest. The floors are not merged
/// here: `Floors` takes them from every layer.
fn merge_layer(merged: &mut toml::Table, mut layer: toml::Table) {
    if let (Some(toml::Value::Integer(lower)), Some(toml::Value::Integer(higher))) = (
        merged.get("config_version"),
        layer.get_mut("config_version"),
    ) {
        *higher = (*higher).max(*lower);
    }
    merge_tables(merged, layer);
}

/// Merge `higher` into `lower`: tables recursively, other values replace.
fn merge_tables(lower: &mut toml::Table, higher: toml::Table) {
    for (key, value) in higher {
        match (lower.get_mut(&key), value) {
            (Some(toml::Value::Table(lower)), toml::Value::Table(higher)) => {
                merge_tables(lower, higher);
            }
            (_, value) => {
                lower.insert(key, value);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sesame_types::v1::{
        HelperProtections, ProcessProtections, SandboxProtections, UnitProtections,
    };

    fn tag(name: &str) -> sesame_types::v1::LaunchTag {
        name.parse().unwrap()
    }

    #[test]
    fn profile_override_is_loaded_and_confined_to_its_owner() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        let name = sesame_types::v1::TrustProfileName::try_from("work").unwrap();
        let path = layout.profile_config_file(&name).unwrap();
        sesame_layout::v1::file::write(
            &path,
            b"[profiles.work]\ncolor = \"#123456\"\n",
            sesame_layout::v1::file::Mode::OwnerOnly,
        )
        .unwrap();
        assert_eq!(
            load_config(&layout).unwrap().profiles["work"]
                .color
                .as_deref(),
            Some("#123456")
        );
        sesame_layout::v1::file::write(
            &path,
            b"[profiles.other]\n",
            sesame_layout::v1::file::Mode::OwnerOnly,
        )
        .unwrap();
        assert!(
            load_config(&layout)
                .unwrap_err()
                .to_string()
                .contains("only [profiles.work]")
        );
    }

    #[test]
    fn startup_uses_the_same_semantic_acceptance_as_reload() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        sesame_layout::v1::file::write(
            &layout.config_file().unwrap(),
            b"[profiles.work]\nextends = \"missing\"\n",
            sesame_layout::v1::file::Mode::OwnerOnly,
        )
        .unwrap();
        assert!(
            load_config(&layout)
                .unwrap_err()
                .to_string()
                .contains("not defined")
        );
    }

    /// The capture of `layers`, lowest first, each named `layer-<n>.toml`.
    fn captured(layers: &[&str]) -> Capture {
        Capture {
            layers: layers
                .iter()
                .enumerate()
                .map(|(index, contents)| {
                    (
                        Layer {
                            path: PathBuf::from(format!("layer-{index}.toml")),
                            writable: true,
                            profile: None,
                        },
                        contents.as_bytes().to_vec(),
                    )
                })
                .collect(),
            installation: (PathBuf::from("installation.toml"), None),
        }
    }

    /// The configuration `load_config` produces from `layers`, lowest first.
    fn merged(layers: &[&str]) -> Config {
        captured(layers).config().unwrap()
    }

    /// A floor is the strictest any layer sets: a later layer that states
    /// less, or the default, lowers nothing, in either order.
    #[test]
    fn a_floor_is_raised_by_any_layer_and_lowered_by_none() {
        use sesame_types::v1::AuditCustodyFloor::{Prefer, Require};
        use sesame_types::v1::SandboxProtection::{Filesystem, PathnameSockets, Scopes};
        let strict = "[global.sandbox]\nrequire = [\"scopes\", \"filesystem\"]\n\
                      [global.audit]\ncustody = \"require\"\n";
        let lax = "[global.sandbox]\nrequire = [\"pathname-sockets\"]\n\
                   [global.audit]\ncustody = \"prefer\"\n";
        for layers in [[strict, lax], [lax, strict]] {
            let config = merged(&layers);
            assert_eq!(
                config.global.sandbox.require.protections(),
                SandboxProtections::of(&[Filesystem, Scopes, PathnameSockets])
            );
            assert_eq!(config.global.audit.custody.level(), Require);
        }
        let unset = merged(&[strict, "[global]\ndefault_profile = \"work\"\n"]);
        assert_eq!(
            unset.global.sandbox.require.protections(),
            SandboxProtections::of(&[Filesystem, Scopes])
        );
        assert_eq!(unset.global.audit.custody.level(), Require);
        let none = merged(&[lax]);
        assert_eq!(none.global.audit.custody.level(), Prefer);
    }

    /// The locked-memory floor is the greatest any layer sets, in either
    /// order, names the layers that set it, and what a daemon asks for is
    /// never below it. `locked` is an ordinary setting: the highest layer's.
    #[test]
    fn the_locked_memory_floor_is_the_greatest_any_layer_sets() {
        let high = "[global.memory]\nrequire_locked = \"128M\"\n";
        let low = "[global.memory]\nrequire_locked = \"16M\"\nlocked = \"32M\"\n";
        for layers in [[high, low], [low, high]] {
            let memory = merged(&layers).global.memory;
            assert_eq!(memory.require_locked.level().to_string(), "128M");
            assert_eq!(memory.asked().to_string(), "128M");
        }
        assert_eq!(merged(&[high, low]).global.memory.locked.to_string(), "32M");
        assert_eq!(merged(&[low, high]).global.memory.locked.to_string(), "32M");
        let config = merged(&[low, "[global]\ndefault_profile = \"work\"\n", high]);
        assert_eq!(
            config.global.memory.require_locked.origin(),
            "layer-0.toml, layer-2.toml"
        );
        let unset = merged(&["[global.memory]\nlocked = \"8M\"\n"])
            .global
            .memory;
        assert_eq!(unset.require_locked.level().bytes(), 0);
        assert_eq!(unset.require_locked.origin(), "default");
        assert_eq!(unset.asked().to_string(), "8M");
    }

    /// Each floor names the layers that set it, and none where it is the
    /// default.
    #[test]
    fn each_floor_keeps_the_layers_that_set_it() {
        let config = merged(&[
            "[global.sandbox]\nrequire = [\"scopes\"]\n",
            "[global.audit]\ncustody = \"prefer\"\n",
            "[global.audit]\ncustody = \"require\"\n[global.sandbox]\nrequire = [\"udp\"]\n",
        ]);
        assert_eq!(
            config.global.sandbox.require.origin(),
            "layer-0.toml, layer-2.toml"
        );
        // A daemon below the floor is told the floor's key, those layers
        // and what it lacks.
        let below = config
            .global
            .sandbox
            .require
            .hold(
                SandboxProtections::from(sesame_types::v1::SandboxProtection::Udp),
                "Host runs Linux 7.1.0.",
            )
            .unwrap_err();
        assert_eq!(
            below,
            "Policy: [global.sandbox] require includes udp. Source: layer-0.toml, layer-2.toml. \
             Cause: Host runs Linux 7.1.0. udp: not enforced. Control: Landlock blocks UDP bind, \
             connect and send. Remediation: Run Linux 7.2 or later."
        );
        assert_eq!(config.global.audit.custody.origin(), "layer-2.toml");
        let defaults = merged(&["[global]\ndefault_profile = \"work\"\n"]);
        assert_eq!(
            defaults.global.sandbox,
            crate::v1::schema::SandboxConfig::default()
        );
        assert_eq!(
            defaults.global.audit,
            crate::v1::schema::AuditCustodyConfig::default()
        );
        assert_eq!(
            defaults.global.memory,
            crate::v1::schema::MemoryConfig::default()
        );
        assert_eq!(defaults.global.audit.custody.origin(), "default");
    }

    /// The unit floor is every protection any layer names, in either
    /// order and in the order of `UnitProtection::ALL`, names the layers
    /// that name one, and is apart from the kernel's floor.
    #[test]
    fn the_unit_floor_is_every_protection_any_layer_names() {
        use sesame_types::v1::UnitProtection::{Home, Network, System};
        let one = "[global.sandbox]\nrequire_unit = [\"network\", \"system\"]\n";
        let other = "[global.sandbox]\nrequire_unit = [\"home\"]\nrequire = [\"scopes\"]\n";
        for layers in [[one, other], [other, one]] {
            let config = merged(&layers);
            assert_eq!(
                config.global.sandbox.require_unit.protections(),
                UnitProtections::of(&[System, Home, Network])
            );
            assert_eq!(
                config.global.sandbox.require.protections(),
                SandboxProtections::from(sesame_types::v1::SandboxProtection::Scopes)
            );
        }
        let config = merged(&[one, "[global]\ndefault_profile = \"work\"\n", other]);
        let sandbox = &config.global.sandbox;
        assert_eq!(sandbox.require_unit.origin(), "layer-0.toml, layer-2.toml");
        assert_eq!(sandbox.require.origin(), "layer-2.toml");
        let unset = merged(&[one, "[global.sandbox]\nrequire_unit = []\n"]);
        assert_eq!(
            unset.global.sandbox.require_unit.protections(),
            UnitProtections::of(&[System, Network])
        );
        assert_eq!(unset.global.sandbox.require_unit.origin(), "layer-0.toml");
    }

    /// The helper floor is raised as every floor is: every protection any
    /// layer names, in the kind's order, with the layers that name one.
    #[test]
    fn the_helper_floor_is_every_protection_any_layer_names() {
        use sesame_types::v1::HelperProtection::{DescriptorRefusal, Serving};
        let one = "[global.sandbox]\nrequire_helper = [\"descriptor-refusal\"]\n";
        let other = "[global.sandbox]\nrequire_helper = [\"serving\"]\n";
        for layers in [[one, other], [other, one]] {
            let floor = merged(&layers).global.sandbox.require_helper;
            assert_eq!(
                floor.protections(),
                HelperProtections::of(&[Serving, DescriptorRefusal])
            );
            assert_eq!(floor.origin(), "layer-0.toml, layer-1.toml");
            assert_eq!(floor.hold(HelperProtections::EMPTY, ""), Ok(()));
            assert!(floor.hold(Serving.into(), "").unwrap_err().starts_with(
                "Policy: [global.sandbox] require_helper includes serving. Source: \
                     layer-0.toml, layer-1.toml. serving: not enforced."
            ));
        }
    }

    /// The process floor is every protection any layer names, names the
    /// layers that name one, and no later layer removes from it.
    #[test]
    fn the_process_floor_is_every_protection_any_layer_names() {
        use sesame_types::v1::ProcessProtection::Untraceable;
        let stated = "[global.sandbox]\nrequire_process = [\"untraceable\"]\n";
        let empty = "[global.sandbox]\nrequire_process = []\n";
        for layers in [[stated, empty], [empty, stated]] {
            let config = merged(&layers);
            assert_eq!(
                config.global.sandbox.require_process.protections(),
                ProcessProtections::from(Untraceable)
            );
            assert_eq!(
                config.global.sandbox.require_unit.protections(),
                UnitProtections::EMPTY
            );
        }
        assert_eq!(
            merged(&[empty, stated])
                .global
                .sandbox
                .require_process
                .origin(),
            "layer-1.toml"
        );
        assert_eq!(
            merged(&[empty]).global.sandbox.require_process.origin(),
            "default"
        );
    }

    /// What the system policy sets, no user layer overrides: it is the
    /// highest layer.
    #[test]
    fn the_system_policy_overrides_the_user_layers() {
        let (root, layout) = held_root();
        let user = layout.config_file().unwrap();
        let drop_in = layout.config_drop_in_dir().unwrap().join("90-local.toml");
        write_policy(&root, &layout, "[crypto]\naudit_hash = \"sha256\"\n");
        for (path, contents) in [
            (
                &user,
                "[crypto]\naudit_hash = \"blake3\"\nkdf = \"pbkdf2-sha256\"\n",
            ),
            (&drop_in, "[crypto]\naudit_hash = \"blake3\"\n"),
        ] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let config = load_config(&layout).unwrap();
        assert_eq!(config.crypto.audit_hash, "sha256");
        assert_eq!(config.crypto.kdf, "pbkdf2-sha256");
    }

    /// A root custody accepts as this user's, and the layout beneath it.
    #[cfg(unix)]
    fn held_root() -> (sesame_platform_unix::v1::test_seams::CustodyRoot, Layout) {
        let root = sesame_platform_unix::v1::test_seams::CustodyRoot::new();
        let layout = Layout::under(root.path());
        (root, layout)
    }

    /// Publish `contents` as `layout`'s system policy and return its path.
    #[cfg(unix)]
    fn write_policy(
        root: &sesame_platform_unix::v1::test_seams::CustodyRoot,
        layout: &Layout,
        contents: &str,
    ) -> PathBuf {
        let path = layout.system_policy_file().unwrap().to_path_buf();
        root.publish_configuration(&path, contents.as_bytes());
        path
    }

    /// A policy file or directory another account can write, and a link
    /// in the file's place, are errors naming the file: none is loaded as
    /// policy. The layout's system owner is this user.
    #[cfg(unix)]
    #[test]
    fn a_policy_another_account_can_write_is_refused_and_never_read() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let (root, layout) = held_root();
        let refused = || {
            let error = load_config(&layout).unwrap_err().to_string();
            assert!(error.contains("policy.toml"), "{error}");
            assert!(error.contains("not read as the system policy"), "{error}");
        };
        let floor = || load_config(&layout).unwrap().global.audit.custody.level();

        let stated = "[global.audit]\ncustody = \"require\"\n";
        let path = write_policy(&root, &layout, stated);
        assert_eq!(floor(), sesame_types::v1::AuditCustodyFloor::Require);
        mode(&path, 0o664);
        refused();
        mode(&path, 0o644);
        mode(path.parent().unwrap(), 0o777);
        refused();
        mode(path.parent().unwrap(), 0o755);

        let elsewhere = root.path().join("elsewhere.toml");
        std::fs::write(&elsewhere, stated).unwrap();
        mode(&elsewhere, 0o644);
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        refused();

        std::fs::remove_file(&path).unwrap();
        assert_eq!(floor(), sesame_types::v1::AuditCustodyFloor::Prefer);
        std::fs::remove_dir(path.parent().unwrap()).unwrap();
        assert_eq!(floor(), sesame_types::v1::AuditCustodyFloor::Prefer);
    }

    /// A layout with no system policy, or none in an existing directory,
    /// loads without one.
    #[cfg(unix)]
    #[test]
    fn an_absent_system_policy_is_no_layer() {
        let (root, layout) = held_root();
        assert!(load_config(&layout).is_ok());
        let path = write_policy(&root, &layout, "");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            load_config(&layout).unwrap().global.audit.custody.origin(),
            "default"
        );
    }

    #[test]
    fn default_config_roundtrips_toml() {
        let config = Config::default();
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed: Config = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.config_version, config.config_version);
        assert_eq!(parsed.global.default_profile, config.global.default_profile);
    }

    #[test]
    fn load_config_returns_defaults_when_no_files() {
        let root = tempfile::tempdir().unwrap();
        let layout = Layout::under(root.path());
        let config = load_config(&layout).unwrap();
        // The literal: changing `CONFIG_VERSION` is a decision made here too.
        assert_eq!(crate::v1::schema::CONFIG_VERSION, 3);
        assert_eq!(config.config_version, 3);
        assert_eq!(&*config.global.default_profile, "default");
        assert!(config.profiles.is_empty());
    }

    #[test]
    fn a_capture_holds_every_present_layer_in_loading_order() {
        let (root, layout) = held_root();
        let policy = write_policy(&root, &layout, "[profiles.a]\n");
        let user = layout.config_file().unwrap();
        let drop_in = layout.config_drop_in_dir().unwrap().join("10-local.toml");
        for (path, contents) in [(&user, "[profiles.b]\n"), (&drop_in, "[profiles.c]\n")] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let capture = Capture::of(&layout).unwrap();
        let paths: Vec<&PathBuf> = capture
            .layers
            .iter()
            .map(|(layer, _)| &layer.path)
            .collect();
        assert_eq!(paths, [&user, &drop_in, &policy]);
        let config = capture.config().unwrap();
        assert_eq!(config.profiles.keys().collect::<Vec<_>>(), ["a", "b", "c"]);
    }

    #[test]
    fn the_layer_directories_include_the_drop_in_directory() {
        let layout = Layout::under(Path::new("/r"));
        assert_eq!(
            LayerSpec::of(&layout).unwrap().directories().unwrap(),
            [
                PathBuf::from("/r/config/pds"),
                PathBuf::from("/r/config/pds/config.d"),
                PathBuf::from("/r/config/pds/profiles"),
                PathBuf::from("/r/etc/pds"),
            ]
        );
    }

    #[test]
    fn agents_config_defaults_in_config() {
        let config = Config::default();
        assert_eq!(config.agents.default.agent_type, "human");
        assert_eq!(config.agents.default.default_capabilities, vec!["admin"]);
        assert!(config.agents.default.require_master_password);
        assert!(config.agents.agents.is_empty());
    }

    #[test]
    fn extensions_config_defaults_in_config() {
        let config = Config::default();
        assert_eq!(
            config.extensions.policy.allowed_registries,
            Vec::<String>::new()
        );
        assert!(!config.extensions.policy.require_signature);
    }

    #[test]
    fn config_without_agents_section_loads() {
        let toml_str = r#"
            config_version = 2
            [global]
            default_profile = "default"
        "#;
        let parsed: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(parsed.agents.default.agent_type, "human");
        assert_eq!(
            parsed.extensions.policy.allowed_registries,
            Vec::<String>::new()
        );
    }

    #[test]
    fn merge_overlay_profile() {
        let config = merged(&["", "[profiles.work]\ncolor = \"#ff0000\"\n"]);
        assert_eq!(config.profiles["work"].color.as_deref(), Some("#ff0000"));
    }

    #[test]
    fn merge_overlay_crypto() {
        // A later layer that does not set the field keeps the override.
        let config = merged(&["[crypto]\naudit_hash = \"sha256\"\n", "[crypto]\n"]);
        assert_eq!(config.crypto.audit_hash, "sha256");
        assert_eq!(
            config.crypto().unwrap().audit_hash,
            sesame_types::v1::AuditHash::Sha256
        );
    }

    #[test]
    fn later_layer_settings_reach_an_existing_profile() {
        let launcher = sesame_types::v1::Daemon::Launcher.name();
        let config = merged(&[
            "[profiles.work]\ncolor = \"#00ff00\"\n",
            &format!(
                "[profiles.work.secrets.access]\n\"{launcher}\" = [\"api-key\"]\n\
                 [profiles.work.wm]\nshow_title = false\ndwell_ms = 400\n"
            ),
        ]);
        let work = &config.profiles["work"];
        assert_eq!(work.color.as_deref(), Some("#00ff00"));
        assert_eq!(work.secrets.access[launcher], ["api-key"]);
        assert!(!work.wm.show_title);
        assert_eq!(work.wm.dwell_ms, 400);
    }

    /// A configuration `sesame init` wrote before `wm.dwell_ms` (its `[wm]`
    /// table sets `overlay_delay_ms` and `quick_switch_threshold_ms`)
    /// loads: each retired key is named with its replacement and ignored,
    /// and `dwell_ms` keeps its default.
    #[test]
    fn a_retired_wm_key_is_named_and_ignored() {
        let written_before = "[profiles.default.wm]\nhint_keys = \"asdfghjkl\"\n\
                              overlay_delay_ms = 150\nquick_switch_threshold_ms = 400\n";
        let named = retired_keys(&toml::from_str(written_before).unwrap());
        assert_eq!(named.len(), 2, "{named:?}");
        for retired in ["quick_switch_threshold_ms", "overlay_delay_ms"] {
            assert!(
                named
                    .iter()
                    .any(|n| n.contains(&format!("profiles.default.wm.{retired}"))
                        && n.contains("dwell_ms")),
                "{named:?}"
            );
        }
        let config = merged(&[written_before]);
        assert_eq!(config.profiles["default"].wm.dwell_ms, 250);
        assert_eq!(
            retired_keys(&toml::from_str("[profiles.work.wm]\ndwell_ms = 400\n").unwrap()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn later_layer_can_set_the_default_profile_back_to_default() {
        let config = merged(&[
            "[global]\ndefault_profile = \"work\"\n",
            "[global]\ndefault_profile = \"default\"\n",
        ]);
        assert_eq!(config.global.default_profile.as_ref(), "default");
    }

    #[test]
    fn only_the_root_configuration_version_keeps_the_highest() {
        let one = "config_version = 4\n[nested]\nconfig_version = 4\n";
        let two = "config_version = 3\n[nested]\nconfig_version = 3\n";
        for (lower, higher, nested) in [(one, two, 3), (two, one, 4)] {
            let mut table = toml::from_str(lower).unwrap();
            merge_layer(&mut table, toml::from_str(higher).unwrap());
            assert_eq!(table["config_version"].as_integer(), Some(4));
            assert_eq!(table["nested"]["config_version"].as_integer(), Some(nested));
            assert_eq!(merged(&[lower, higher]).config_version, 4);
        }
    }

    #[test]
    fn schema_errors_name_the_layer() {
        let err = parse_layer("[global]\ndefault_profile = 7\n").unwrap_err();
        assert!(err.contains("schema"), "{err}");
    }

    #[test]
    fn merge_preserves_default_key_bindings() {
        let config = merged(&[
            "[profiles.default]\n",
            "[profiles.default]\ncolor = \"#fff\"\n",
        ]);
        assert_eq!(
            config.profiles["default"].wm.key_bindings.len(),
            crate::v1::schema::WmConfig::default().key_bindings.len()
        );
    }

    #[test]
    fn a_wm_table_without_key_bindings_keeps_the_default_bindings() {
        let config = merged(&["[profiles.default.wm]\nshow_title = false\n"]);
        let wm = &config.profiles["default"].wm;
        assert!(!wm.show_title);
        assert_eq!(
            wm.key_bindings,
            crate::v1::schema::WmConfig::default().key_bindings
        );
    }

    #[test]
    fn a_configured_key_replaces_only_that_default_binding() {
        let config = merged(&[
            "[profiles.default.wm.key_bindings.v]\napps = [\"vivaldi\"]\nlaunch = \"vivaldi\"\n",
        ]);
        let bindings = &config.profiles["default"].wm.key_bindings;
        let defaults = crate::v1::schema::WmConfig::default().key_bindings;
        assert_eq!(bindings["v"].apps, ["vivaldi"]);
        assert_eq!(bindings["v"].launch_name(), Some("vivaldi"));
        assert_eq!(bindings.len(), defaults.len());
        for (key, binding) in &defaults {
            if key != "v" {
                assert_eq!(&bindings[key], binding, "default binding {key} kept");
            }
        }
    }

    #[test]
    fn enabled_false_turns_a_default_key_off_and_an_empty_binding_changes_nothing() {
        let defaults = crate::v1::schema::WmConfig::default().key_bindings;
        let config = merged(&["[profiles.default.wm.key_bindings.t]\n"]);
        assert_eq!(
            config.profiles["default"].wm.key_bindings["t"],
            defaults["t"]
        );
        let config = merged(&["[profiles.default.wm.key_bindings.t]\nenabled = false\n"]);
        assert!(!config.profiles["default"].wm.key_bindings["t"].enabled);
    }

    /// Every layer stacks a binding field by field, the compiled defaults
    /// included: the user file sets `launch` over the compiled role, a
    /// drop-in sets `tags`, and each keeps what the others set.
    #[test]
    fn bindings_stack_field_by_field_across_every_layer() {
        let config = merged(&[
            "[profiles.default.wm.key_bindings.w]\nlaunch = \"firefox\"\n",
            "[profiles.default.wm.key_bindings.w]\ntags = [\"dev\"]\n",
        ]);
        let w = &config.profiles["default"].wm.key_bindings["w"];
        assert_eq!(w.role, Some(sesame_types::v1::AppRole::WebBrowser));
        assert_eq!(w.launch_name(), Some("firefox"));
        assert_eq!(w.tags, [tag("dev")]);
        let cleared = merged(&[
            "[profiles.default.wm.key_bindings.w]\nlaunch = \"firefox\"\n",
            "[profiles.default.wm.key_bindings.w]\nlaunch = \"\"\nrole = \"none\"\n",
        ]);
        let w = &cleared.profiles["default"].wm.key_bindings["w"];
        assert_eq!((w.role, w.launch_name()), (None, None));
    }

    #[test]
    fn merge_overlay_key_binding_overrides_matching_key() {
        let config = merged(&[
            "[profiles.default.wm.key_bindings.f]\napps = [\"firefox\"]\n\
             [profiles.default.wm.key_bindings.g]\napps = [\"ghostty\"]\n",
            "[profiles.default.wm.key_bindings.g]\napps = [\"custom-app\"]\n\
             launch = \"custom-app\"\ntags = [\"my-tag\"]\n",
        ]);
        let bindings = &config.profiles["default"].wm.key_bindings;
        assert_eq!(bindings["g"].apps, ["custom-app"]);
        assert_eq!(bindings["g"].tags, [tag("my-tag")]);
        assert_eq!(bindings["f"].apps, ["firefox"]);
    }

    #[test]
    fn merge_preserves_launch_profiles() {
        let config = merged(&[
            "[profiles.default.launch_profiles.dev-rust]\nenv = { RUST_LOG = \"debug\" }\n",
            "[profiles.default.launch_profiles.ai-tools]\nsecrets = [\"anthropic-api-key\"]\n",
        ]);
        let launch_profiles = &config.profiles["default"].launch_profiles;
        assert!(launch_profiles.contains_key("dev-rust"));
        assert!(launch_profiles.contains_key("ai-tools"));
    }

    #[test]
    fn full_config_with_launch_profiles_roundtrips() {
        let toml_str = r#"
            config_version = 3

            [global]
            default_profile = "default"

            [profiles.default]
            name = "default"

            [profiles.default.launch_profiles.dev-rust]
            env = { RUST_LOG = "debug" }
            secrets = ["github-token"]
            devshell = "/workspace#rust"

            [profiles.default.wm.key_bindings.g]
            apps = ["ghostty"]
            launch = "ghostty"
            tags = ["dev-rust"]
        "#;
        let parsed: Config = toml::from_str(toml_str).unwrap();
        assert!(
            parsed.profiles["default"]
                .launch_profiles
                .contains_key("dev-rust")
        );
        let lp = &parsed.profiles["default"].launch_profiles["dev-rust"];
        assert_eq!(lp.env["RUST_LOG"], "debug");
        assert_eq!(lp.secrets, vec!["github-token"]);
        assert_eq!(lp.devshell.as_deref(), Some("/workspace#rust"));
        assert_eq!(
            parsed.profiles["default"].wm.key_bindings["g"].tags,
            [tag("dev-rust")]
        );
    }
}
